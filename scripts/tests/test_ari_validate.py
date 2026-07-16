from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


SCRIPTS = Path(__file__).resolve().parents[1]
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import ari_validate
import ari_inventory


_VALIDATOR_DERIVED_HEADINGS = set(ari_validate.CANON_VALIDATOR_DERIVED_SURFACES)
_BEHAVIOR_HEADINGS = {
    "Executive system model",
    "System context and external dependencies",
    "Repository and component atlas",
    "Startup, lifecycle, and execution model",
    "End-to-end control and data flows",
    "Components",
    "Interfaces, APIs, commands, events, and contracts",
}
_NEGATIVE_HEADINGS = [
    heading
    for heading in ari_validate.CANON_SURFACE_HEADINGS
    if heading not in _VALIDATOR_DERIVED_HEADINGS | _BEHAVIOR_HEADINGS
]
_NEGATIVE_SURFACE_CLAIMS = {
    heading: f"ARI-C-SURF-{index:03d}"
    for index, heading in enumerate(_NEGATIVE_HEADINGS, 1)
}


def _bytes(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def _hash_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _write_json(path: Path, value: object) -> str:
    data = _bytes(value)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return _hash_bytes(data)


def _write_jsonl(path: Path, values: list[dict[str, object]]) -> None:
    path.write_text("".join(json.dumps(value, sort_keys=True) + "\n" for value in values), encoding="utf-8")


def _read_jsonl(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _write(path: Path, data: bytes) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return _hash_bytes(data)


def _seal_negative_search_contract(
    run: Path,
    receipt: dict[str, object],
    *,
    pattern_artifact: bool = False,
) -> None:
    evidence_id = str(receipt["id"])
    searched_paths = list(receipt["searched_paths"])
    path_digest = ari_validate._ordered_string_list_digest(searched_paths)
    receipt["searched_paths_sha256"] = path_digest
    path_document = {
        "schema": ari_validate.NEGATIVE_SEARCH_PATHS_SCHEMA,
        "searched_universe_id": receipt["searched_universe_id"],
        "searched_paths": searched_paths,
        "searched_paths_sha256": path_digest,
        "excluded_paths": receipt["excluded_paths"],
    }
    path_relative = f"evidence/{evidence_id}.paths.json"
    path_artifact_digest = _write(
        run / path_relative, ari_validate._canonical_json_bytes(path_document)
    )
    path_reference = {"path": path_relative, "sha256": path_artifact_digest}

    contract_relative = f"evidence/{evidence_id}.invocation.json"
    stdout = receipt.get("stdout")
    result_relative = (
        str(stdout["path"])
        if isinstance(stdout, dict) and isinstance(stdout.get("path"), str)
        else f"evidence/{evidence_id}.result.json"
    )
    receipt["stdout"] = {"path": result_relative, "sha256": "0" * 64}
    tool = receipt["tool"]
    assert isinstance(tool, dict)
    argv_template = [
        str(tool["name"]),
        "--ari-invocation",
        contract_relative,
        "--ari-invocation-sha256",
        ari_validate.NEGATIVE_SEARCH_DIGEST_PLACEHOLDER,
        "--query",
        str(receipt["query"]),
        "--universe",
        str(receipt["searched_universe_id"]),
        "--paths",
        path_relative,
        "--paths-sha256",
        path_artifact_digest,
    ]
    receipt["contract_binding"] = {
        "argv_path_index": 2,
        "argv_sha256_index": 4,
    }
    receipt["path_binding"] = {
        "mode": "artifact",
        "artifact": path_reference,
        "argv_path_index": 10,
        "argv_sha256_index": 12,
    }

    patterns = list(receipt["patterns"])
    if pattern_artifact:
        pattern_document = {
            "schema": ari_validate.NEGATIVE_SEARCH_PATTERNS_SCHEMA,
            "patterns": patterns,
        }
        pattern_relative = f"evidence/{evidence_id}.patterns.json"
        pattern_digest = _write(
            run / pattern_relative,
            ari_validate._canonical_json_bytes(pattern_document),
        )
        pattern_path_index = len(argv_template) + 1
        argv_template.extend(["--patterns", pattern_relative])
        pattern_digest_index = len(argv_template) + 1
        argv_template.extend(["--patterns-sha256", pattern_digest])
        receipt["pattern_binding"] = {
            "mode": "artifact",
            "artifact": {"path": pattern_relative, "sha256": pattern_digest},
            "argv_path_index": pattern_path_index,
            "argv_sha256_index": pattern_digest_index,
        }
    else:
        pattern_indices: list[int] = []
        for pattern in patterns:
            argv_template.append("--pattern")
            pattern_indices.append(len(argv_template))
            argv_template.append(str(pattern))
        receipt["pattern_binding"] = {
            "mode": "argv",
            "argv_indices": pattern_indices,
        }
    argv_template.extend(
        [
            "--case-sensitive",
            "true" if receipt["case_sensitive"] is True else "false",
            "--encoding",
            str(receipt["encoding"]),
            "--result",
            result_relative,
        ]
    )
    receipt["result_binding"] = {"argv_path_index": len(argv_template) - 1}
    receipt["argv_template"] = argv_template

    _reseal_negative_search_artifacts(run, receipt)


def _reseal_negative_search_artifacts(
    run: Path, receipt: dict[str, object]
) -> None:
    contract = ari_validate._negative_search_contract_from_receipt(receipt)
    data = ari_validate._canonical_json_bytes(contract)
    contract_relative = f"evidence/{receipt['id']}.invocation.json"
    digest = _write(run / contract_relative, data)
    receipt["invocation_contract"] = contract
    receipt["invocation_contract_sha256"] = digest
    receipt["invocation_contract_artifact"] = {
        "path": contract_relative,
        "sha256": digest,
    }
    argv_template = receipt["argv_template"]
    assert isinstance(argv_template, list)
    receipt["argv"] = [
        digest
        if value == ari_validate.NEGATIVE_SEARCH_DIGEST_PLACEHOLDER
        else value
        for value in argv_template
    ]
    result_document = ari_validate._negative_search_result_from_receipt(
        receipt, digest
    )
    stdout = receipt["stdout"]
    assert isinstance(stdout, dict)
    result_relative = str(stdout["path"])
    result_digest = _write(
        run / result_relative,
        ari_validate._canonical_json_bytes(result_document),
    )
    receipt["stdout"] = {"path": result_relative, "sha256": result_digest}


def _seal_challenge_method_contract(
    run: Path, receipt: dict[str, object]
) -> None:
    contract = receipt["challenge_method"]
    data = ari_validate._canonical_json_bytes(contract)
    relative = f"evidence/{receipt['id']}.challenge-method.json"
    digest = _write(run / relative, data)
    reference = {"path": relative, "sha256": digest}
    previous_reference = receipt.get("challenge_method_artifact")
    receipt["challenge_method_sha256"] = digest
    receipt["challenge_method_artifact"] = reference
    artifacts = receipt.setdefault("artifacts", [])
    assert isinstance(artifacts, list)
    if isinstance(previous_reference, dict):
        artifacts[:] = [item for item in artifacts if item != previous_reference]
    artifacts.append(reference)


def _canon_text(
    run_id: str,
    snapshot_id: str,
    universe_id: str,
    scope_sha256: str,
    scope: dict[str, object],
) -> str:
    status = (
        "# Project Canon\n\n"
        "## Canon status\n\n"
        "- ARI status: `CURRENT / CLOSED`\n"
        f"- Run ID: `{run_id}`\n"
        f"- Snapshot ID: `{snapshot_id}`\n"
        "- Profile: `canon`\n"
        "- Topology: `cross-model-cross-method`\n"
        f"- Discovery universe: `{universe_id}`\n"
        "- Closing freshness: `VERIFY`\n\n"
    )
    bodies = []
    for heading in ari_validate.CANON_SURFACE_HEADINGS[1:]:
        if heading == "Coverage, overlap, validation, and freshness":
            material_claims = 1 + len(_NEGATIVE_HEADINGS)
            body = (
                "Integer numerators/denominators.\n\n"
                "- Disposition: 2/2\n"
                "- Examination: 2/2\n"
                "- Overlap: 1/1\n"
                "- Boundary: 1/1\n"
                f"- Evidence: {material_claims}/{material_claims}\n"
                "- Validation: 0/0\n"
                f"- Citation: {material_claims}/{material_claims}\n"
                "- Saturation: 0/0\n"
                "- Freshness: 1/1\n\n"
                "### Grounding\n\n"
                f"- Run ID: `{run_id}`\n\n"
                f"- Snapshot ID: `{snapshot_id}`\n\n"
                "- Status: `CURRENT / CLOSED`\n\n"
                "- Ledger: `claims.jsonl`\n\n"
                "- Staleness: regenerate"
            )
        elif heading == "Change report":
            body = "No prior canon baseline."
        elif heading == "Scope, permissions, and limitations":
            body = ari_validate._scope_surface_markdown(scope, scope_sha256)
        elif heading == "Executive system model":
            body = (
                "### TL;DR\n\n"
                "The bounded fixture answers one controlled request through a small direct "
                "call path fixed by the current snapshot. [ARI-C-0001]\n\n"
                "### One-page executive brief\n\n"
                "The caller reaches the answer component directly; its primary invariant is "
                "the established return value. [ARI-C-0001]\n\n"
                "### System heartbeat\n\n"
                "A caller invokes the function, bounded work occurs, and the established result "
                "returns to that caller. [ARI-C-0001]\n\n"
                "### Memory palace — analogy and reality bridge\n\n"
                "As a memory aid, picture one doorway leading to one answer desk. Reality bridge: "
                "the doorway is ARI-E-0001 and the desk is ARI-SEC-0001. [ARI-C-0001]\n\n"
                "### Grounded architecture diagram\n\n"
                "The diagram binds its caller-to-component relationship to the reconciled edge. "
                "[ARI-C-0001]\n\n"
                "```mermaid\nflowchart LR\n  Caller -->|ARI-E-0001| Component[ARI-SEC-0001]\n```"
            )
        elif heading in _BEHAVIOR_HEADINGS:
            body = (
                f"The bounded answer fixture supports this {heading.lower()} surface under "
                "the captured snapshot and invocation. [ARI-C-0001]"
            )
        else:
            claim_id = _NEGATIVE_SURFACE_CLAIMS[heading]
            body = (
                f"No separate {heading.lower()} mechanism was found in the complete bounded "
                f"snapshot. [{claim_id}]"
            )
        bodies.append(f"## {heading}\n\n{body}\n")
    return status + "\n".join(bodies)


def _examiner_artifact(
    kind: str,
    *,
    pass_id: str,
    run_id: str,
    snapshot_id: str,
    profile: str,
    topology: str,
    universe_id: str,
    inventory_id: str,
    section_id: str,
    examiner_id: str,
    context_id: str,
    model_identity: str,
    lane: str,
    unit_ids: list[str],
    claim_dispositions: list[dict[str, object]] | None = None,
    method_evidence_ids: list[str] | None = None,
) -> bytes:
    schema_name = "REPORT" if kind == "report" else "PACKET"
    schema_value = "ari.report.v1" if kind == "report" else "ari.packet.v1"
    lines = [
        f"<!-- ARI-{schema_name}-SCHEMA: {schema_value} -->",
        f"<!-- ARI-PASS-ID: {pass_id} -->",
        f"<!-- ARI-RUN-ID: {run_id} -->",
        f"<!-- ARI-SNAPSHOT-ID: {snapshot_id} -->",
        f"<!-- ARI-PROFILE: {profile} -->",
        f"<!-- ARI-TOPOLOGY: {topology} -->",
        f"<!-- ARI-UNIVERSE-ID: {universe_id} -->",
        f"<!-- ARI-INVENTORY-ID: {inventory_id} -->",
        f"<!-- ARI-SECTION-ID: {section_id} -->",
        f"<!-- ARI-EXAMINER-ID: {examiner_id} -->",
        f"<!-- ARI-CONTEXT-ID: {context_id} -->",
        f"<!-- ARI-MODEL-IDENTITY: {model_identity} -->",
        f"<!-- ARI-LANE: {lane} -->",
        f"<!-- ARI-UNIT-IDS: {ari_validate._id_list_json(unit_ids)} -->",
        f"<!-- ARI-UNIT-DIGEST: {ari_validate._id_list_digest(unit_ids)} -->",
    ]
    if claim_dispositions is not None:
        claim_ids = [str(record["claim_id"]) for record in claim_dispositions]
        lines.extend(
            [
                f"<!-- ARI-CLAIM-IDS: {ari_validate._id_list_json(claim_ids)} -->",
                f"<!-- ARI-CLAIM-DISPOSITION-DIGEST: {ari_validate._claim_disposition_digest(claim_dispositions)} -->",
            ]
        )
    if method_evidence_ids is not None:
        lines.append(
            f"<!-- ARI-METHOD-EVIDENCE-IDS: {ari_validate._id_list_json(method_evidence_ids)} -->"
        )
    lines.extend(["", f"# ARI Examiner {kind.title()}", ""])
    headings = ari_validate.REPORT_HEADINGS if kind == "report" else (
        "Identity",
        "Ownership and boundaries",
        "Rails",
        "Required examination",
        "Deliverables",
    )
    for heading in headings:
        lines.extend(
            [
                f"## {heading}",
                "",
                (
                    "The bounded fixture record preserves ARI-C-0001, ARI-V-0001, "
                    "ARI-V-0002, and ARI-E-0001 with snapshot-bound custody, explicit "
                    "negative space, authorization, limitations, and endpoint handoff."
                ),
                "",
            ]
        )
    return ("\n".join(lines) + "\n").encode("utf-8")


def make_closed_run(
    base: Path,
    *,
    publication_output: Path | None = None,
    publication_in_project: bool = False,
    prior_canon: bytes | None = None,
) -> tuple[Path, Path]:
    project = base / "project"
    run = base / "run"
    project.mkdir()
    for name in ("evidence", "packets", "reports", "snapshots"):
        (run / name).mkdir(parents=True)

    intended_output = (
        project / "CANON.md"
        if publication_in_project
        else publication_output.resolve()
        if publication_output is not None
        else run / "CANON.md"
    ).resolve(strict=False)
    if prior_canon is not None:
        _write(intended_output, prior_canon)

    source_hash = _write(project / "src" / "app.py", b"def answer():\n    return 42\n")
    inventory = ari_inventory.scan_inventory(
        project,
        exclude_globs=["CANON.md"] if publication_in_project else [],
        classify_vcs=False,
        captured_at="2026-01-01T00:00:00Z",
    )
    scope = {
        "schema": "ari.scope.v1",
        "run_id": "ARI-R-test",
        "profile": "canon",
        "topology": "cross-model-cross-method",
        "root": str(project),
        "root_model": {
            "canonical_filesystem_root": str(project),
            "canonical_root_count": 1,
            "external_roots": [],
            "external_roots_policy": (
                "not part of the canonical filesystem inventory; each root is either "
                "opaque/attested or bound to a separately captured ari.inventory.v1 image"
            ),
        },
        "include_paths": ["."],
        "exclude_globs": ["CANON.md"] if publication_in_project else [],
        "follow_symlinks": False,
        "content_policy": inventory["content_policy"],
        "omission_policies": inventory["scope"]["omission_policies"],
        "action_policy": {
            "static_reads": True,
            "build_test": True,
            "external_model_sharing": False,
            "output_replace": False,
        },
        "analysis_policy": {
            "materiality": {
                "basis": "FIXTURE",
                "policy": "record every project-relevant behavioral and negative-space claim",
            },
            "stop": {
                "budget_never_closes": True,
                "policy": "stop only after a sealed zero-yield challenge or an explicit safety boundary",
            },
            "ttl": {
                "runtime_receipt_seconds": 31_536_000,
                "external_receipt_seconds": 31_536_000,
            }
        },
        "confidentiality": {"secret_values": "never_record"},
        "publication": {
            "intended_output": str(intended_output),
            "relation_to_canonical_root": "inside_canonical_root" if publication_in_project else "external",
            "derived_subject_path": "CANON.md" if publication_in_project else None,
            "excluded_from_subject_inventory": publication_in_project,
            "replacement": {
                "authorization_class": "output_replace",
                "authorized": prior_canon is not None,
                "existing_at_freeze": prior_canon is not None,
                "requires_force_confirmation": True,
            },
            "prior_bytes": {"status": "ABSENT"},
        },
        "created_at": "2026-01-01T00:00:00Z",
    }
    if prior_canon is not None:
        prior_path = run / "prior" / "CANON.prior.md"
        prior_hash = _write(prior_path, prior_canon)
        scope["action_policy"]["output_replace"] = True
        scope["publication"]["prior_bytes"] = {
            "basis": "DECLARED",
            "bytes": len(prior_canon),
            "canonical_support": False,
            "path": "prior/CANON.prior.md",
            "sha256": prior_hash,
            "status": "CAPTURED_DECLARED_NAVIGATION",
        }
    scope_hash = _write_json(run / "scope.json", scope)
    inventory_hash = _write_json(run / "inventory.json", inventory)
    snapshot_id = "ARI-SNAP-test"
    _write_json(run / "snapshots" / snapshot_id / "inventory.json", inventory)
    snapshot = {
        "schema": "ari.snapshot.v1",
        "snapshot_id": snapshot_id,
        "run_id": "ARI-R-test",
        "profile": "canon",
        "topology": "cross-model-cross-method",
        "captured_at": "2026-01-01T00:00:00Z",
        "root": str(project),
        "scope_sha256": scope_hash,
        "files": [
            {"path": item["path"], "sha256": item["sha256"]}
            for item in inventory["items"]
            if item.get("kind") == "file" and isinstance(item.get("sha256"), str)
        ],
        "inventory_id": inventory["inventory_id"],
        "universe_id": inventory["universe_id"],
        "inventory": {
            "id": inventory["inventory_id"],
            "schema": "ari.inventory.v1",
            "path": f"snapshots/{snapshot_id}/inventory.json",
            "sha256": inventory_hash,
        },
        "freshness": {"mode": "verify", "captured_at": "2026-01-01T00:00:00Z"},
        "staleness": {"state": "fresh_at_capture"},
    }
    snapshot_hash = _write_json(run / "snapshot.json", snapshot)
    unit_ids = [item["id"] for item in inventory["items"]]
    artifact_identity = {
        "run_id": "ARI-R-test",
        "snapshot_id": snapshot_id,
        "profile": "canon",
        "topology": "cross-model-cross-method",
        "universe_id": inventory["universe_id"],
        "inventory_id": inventory["inventory_id"],
        "unit_ids": unit_ids,
    }
    anatomy_claim_dispositions = [
        {
            "claim_id": "ARI-C-0001",
            "state": "ACCEPTED",
            "evidence_ids": ["ARI-V-0001"],
            "disagreement_ids": [],
        },
        *[
            {
                "claim_id": claim_id,
                "state": "ACCEPTED",
                "evidence_ids": ["ARI-V-0004"],
                "disagreement_ids": [],
            }
            for claim_id in _NEGATIVE_SURFACE_CLAIMS.values()
        ],
    ]
    physiology_claim_dispositions = [
        {
            "claim_id": "ARI-C-0001",
            "state": "ACCEPTED",
            "evidence_ids": ["ARI-V-0002"],
            "disagreement_ids": [],
        },
        *[
            {
                "claim_id": claim_id,
                "state": "ACCEPTED",
                "evidence_ids": ["ARI-V-0005"],
                "disagreement_ids": [],
            }
            for claim_id in _NEGATIVE_SURFACE_CLAIMS.values()
        ],
    ]

    anatomy_hash = _write(
        run / "reports" / "anatomy.md",
        _examiner_artifact(
            "report",
            pass_id="ARI-P-0001",
            **artifact_identity,
            section_id="ARI-SEC-001",
            examiner_id="lane-a/examiner-1",
            context_id="context-anatomy",
            model_identity="model-a",
            lane="anatomy",
            claim_dispositions=anatomy_claim_dispositions,
        ),
    )
    anatomy_packet_hash = _write(
        run / "packets" / "anatomy.md",
        _examiner_artifact(
            "packet",
            pass_id="ARI-P-0001",
            **artifact_identity,
            section_id="ARI-SEC-001",
            examiner_id="lane-a/examiner-1",
            context_id="context-anatomy",
            model_identity="model-a",
            lane="anatomy",
        ),
    )
    physiology_hash = _write(
        run / "reports" / "physiology.md",
        _examiner_artifact(
            "report",
            pass_id="ARI-P-0002",
            **artifact_identity,
            section_id="ARI-SEC-001",
            examiner_id="lane-b/examiner-2",
            context_id="context-physiology",
            model_identity="model-b",
            lane="physiology",
            claim_dispositions=physiology_claim_dispositions,
        ),
    )
    physiology_packet_hash = _write(
        run / "packets" / "physiology.md",
        _examiner_artifact(
            "packet",
            pass_id="ARI-P-0002",
            **artifact_identity,
            section_id="ARI-SEC-001",
            examiner_id="lane-b/examiner-2",
            context_id="context-physiology",
            model_identity="model-b",
            lane="physiology",
        ),
    )
    challenge_hash = _write(
        run / "reports" / "challenge.md",
        _examiner_artifact(
            "report",
            pass_id="ARI-CH-0001",
            **artifact_identity,
            section_id="ARI-ALL",
            examiner_id="lane-c/examiner-3",
            context_id="context-challenge",
            model_identity="model-c",
            lane="challenge",
            method_evidence_ids=["ARI-V-CH-SCAN", "ARI-V-CH-NEG"],
        ),
    )
    challenge_packet_hash = _write(
        run / "packets" / "challenge.md",
        _examiner_artifact(
            "packet",
            pass_id="ARI-CH-0001",
            **artifact_identity,
            section_id="ARI-ALL",
            examiner_id="lane-c/examiner-3",
            context_id="context-challenge",
            model_identity="model-c",
            lane="challenge",
        ),
    )
    output_hash = _write(run / "evidence" / "runtime.stdout.txt", b"42\n")
    caller_attestation_hash = _write(
        run / "evidence" / "caller.attestation.txt",
        b"The represented caller invokes answer() and accepts the returned integer.\n",
    )
    negative_search_hash = _write(
        run / "evidence" / "negative-search.stdout.txt",
        b"No matching files or declarations were found in the complete bounded inventory.\n",
    )
    independent_negative_search_hash = _write(
        run / "evidence" / "negative-search-ast.stdout.txt",
        b"Independent syntax-aware scan found no additional surface declarations.\n",
    )
    source_receipt = {
        "schema": "ari.evidence.v1",
        "id": "ARI-V-0001",
        "claim_ids": ["ARI-C-0001"],
        "snapshot_id": snapshot_id,
        "kind": "source",
        "examiner_id": "lane-a/examiner-1",
        "captured_at": "2026-01-01T00:00:00Z",
        "independence_key": "static:src/app.py",
        "applicability": "EXACT",
        "conditions": [],
        "limitations": [],
        "endpoint_ids": ["ARI-SEC-001"],
        "path": "src/app.py",
        "sha256": source_hash,
    }
    runtime_receipt = {
        "schema": "ari.evidence.v1",
        "id": "ARI-V-0002",
        "claim_ids": ["ARI-C-0001"],
        "snapshot_id": snapshot_id,
        "kind": "runtime",
        "examiner_id": "lane-b/examiner-2",
        "captured_at": "2026-01-01T00:00:02Z",
        "independence_key": "runtime:answer",
        "applicability": "EXACT",
        "conditions": [],
        "limitations": [],
        "endpoint_ids": ["EXTERNAL:caller"],
        "argv": ["python", "-c", "print(42)"],
        "cwd": str(project),
        "started_at": "2026-01-01T00:00:01Z",
        "ended_at": "2026-01-01T00:00:02Z",
        "exit_code": 0,
        "timeout_seconds": 30,
        "environment": {"python": "test-fixture"},
        "executor_identity": "test/controlled-runner",
        "subject_identity": {"snapshot_id": snapshot_id, "entrypoint": "answer"},
        "execution_scope": "controlled",
        "side_effects": [],
        "cleanup_result": "not_required",
        "action_classes": ["build_test"],
        "authorization_basis": "scope.action_policy.build_test=true",
        "stdout": {"path": "evidence/runtime.stdout.txt", "sha256": output_hash},
    }
    caller_attestation = {
        "schema": "ari.evidence.v1",
        "id": "ARI-V-0003",
        "claim_ids": ["ARI-C-0001"],
        "snapshot_id": snapshot_id,
        "kind": "attestation",
        "examiner_id": "lane-c/examiner-3",
        "captured_at": "2026-01-01T00:00:03Z",
        "independence_key": "attestation:external-caller",
        "applicability": "EXACT",
        "conditions": [],
        "limitations": ["direct live caller observation was unavailable"],
        "endpoint_ids": ["EXTERNAL:caller"],
        "issuer": "fixture/external-caller-owner",
        "represented_intent": "The represented caller invokes answer() and accepts its result.",
        "direct_evidence_unavailable_reason": "The fixture has no separately operated live caller.",
        "artifacts": [
            {
                "path": "evidence/caller.attestation.txt",
                "sha256": caller_attestation_hash,
            }
        ],
    }
    negative_search_receipt = {
        "schema": "ari.evidence.v1",
        "id": "ARI-V-0004",
        "claim_ids": list(_NEGATIVE_SURFACE_CLAIMS.values()),
        "snapshot_id": snapshot_id,
        "kind": "negative_search",
        "examiner_id": "lane-a/examiner-1",
        "captured_at": "2026-01-01T00:00:04Z",
        "independence_key": "negative-search:complete-inventory",
        "applicability": "EXACT",
        "conditions": ["complete frozen inventory universe"],
        "limitations": [
            "computed names",
            "encrypted or encoded payloads",
            "semantic evasion by computed names remains possible",
        ],
        "query": "surface-specific configuration, persistence, CI, operations, and dependency declarations",
        "patterns": ["config", "migration", "workflow", "deploy", "queue", "license"],
        "searched_universe_id": inventory["universe_id"],
        "searched_paths": [item["path"] for item in inventory["items"]],
        "searched_paths_sha256": ari_validate._ordered_string_list_digest(
            [item["path"] for item in inventory["items"]]
        ),
        "excluded_paths": list(scope["exclude_globs"]),
        "case_sensitive": False,
        "encoding": "utf-8-and-binary-name-scan",
        "search_errors": [],
        "tool": {
            "name": "fixture-negative-search",
            "version": "1",
            "no_match_exit_codes": [0],
        },
        "evasion_limits": ["computed names", "encrypted or encoded payloads"],
        "result": "NO_MATCHES",
        "matches": [],
        "argv": [
            "fixture-negative-search",
            "surface-specific configuration, persistence, CI, operations, and dependency declarations",
            inventory["universe_id"],
            "config",
            "migration",
            "workflow",
            "deploy",
            "queue",
            "license",
        ],
        "pattern_binding": {"mode": "argv", "argv_indices": [3, 4, 5, 6, 7, 8]},
        "cwd": str(project),
        "started_at": "2026-01-01T00:00:03Z",
        "ended_at": "2026-01-01T00:00:04Z",
        "exit_code": 0,
        "exit_classification": "NO_MATCH",
        "timeout_seconds": 30,
        "environment": {"locale": "C.UTF-8"},
        "executor_identity": "test/negative-search-runner",
        "subject_identity": {"snapshot_id": snapshot_id, "root": str(project)},
        "execution_scope": "controlled",
        "side_effects": [],
        "cleanup_result": "not_required",
        "action_classes": ["static_reads"],
        "authorization_basis": "scope.action_policy.static_reads=true",
        "stdout": {
            "path": "evidence/negative-search.stdout.txt",
            "sha256": negative_search_hash,
        },
    }
    independent_negative_search_receipt = dict(negative_search_receipt)
    independent_negative_search_receipt.update(
        {
            "id": "ARI-V-0005",
            "examiner_id": "lane-b/examiner-2",
            "captured_at": "2026-01-01T00:00:05Z",
            "independence_key": "negative-search:syntax-aware-inventory",
            "tool": {
                "name": "fixture-ast-negative-search",
                "version": "1",
                "no_match_exit_codes": [0],
            },
            "argv": [
                "fixture-ast-negative-search",
                negative_search_receipt["query"],
                inventory["universe_id"],
                *negative_search_receipt["patterns"],
            ],
            "started_at": "2026-01-01T00:00:04Z",
            "ended_at": "2026-01-01T00:00:05Z",
            "executor_identity": "test/independent-negative-search-runner",
            "stdout": {
                "path": "evidence/negative-search-ast.stdout.txt",
                "sha256": independent_negative_search_hash,
            },
        }
    )
    _seal_negative_search_contract(run, negative_search_receipt)
    _seal_negative_search_contract(run, independent_negative_search_receipt)
    _write_json(run / "evidence" / "ARI-V-0001.json", source_receipt)
    _write_json(run / "evidence" / "ARI-V-0002.json", runtime_receipt)
    _write_json(run / "evidence" / "ARI-V-0003.json", caller_attestation)
    _write_json(run / "evidence" / "ARI-V-0004.json", negative_search_receipt)
    _write_json(
        run / "evidence" / "ARI-V-0005.json", independent_negative_search_receipt
    )

    challenge_common = {
        "schema": ari_validate.CHALLENGE_METHOD_SCHEMA,
        "challenge_id": "ARI-CH-0001",
        "examiner_id": "lane-c/examiner-3",
        "snapshot_id": snapshot_id,
        "input_universe_id": inventory["universe_id"],
        "resulting_universe_id": inventory["universe_id"],
        "input_inventory_id": inventory["inventory_id"],
        "resulting_inventory_id": inventory["inventory_id"],
        "input_unit_ids": sorted(unit_ids),
        "input_unit_digest": ari_validate._id_list_digest(unit_ids),
        "input_edge_ids": ["ARI-E-0001"],
        "input_edge_digest": ari_validate._id_list_digest(["ARI-E-0001"]),
    }
    inventory_rescan_output_hash = _write(
        run / "evidence" / "challenge-inventory-rescan.stdout.txt",
        b"Complete frozen inventory and edge rescan completed without errors.\n",
    )
    challenge_inventory_receipt = {
        "schema": "ari.evidence.v1",
        "id": "ARI-V-CH-SCAN",
        "claim_ids": [],
        "challenge_id": "ARI-CH-0001",
        "snapshot_id": snapshot_id,
        "kind": "command",
        "examiner_id": "lane-c/examiner-3",
        "captured_at": "2026-01-01T00:00:06Z",
        "independence_key": "challenge:inventory-rescan",
        "applicability": "EXACT",
        "conditions": ["complete frozen inventory and edge ledgers"],
        "limitations": ["runtime-only registrations require a separate method"],
        "argv": [
            "fixture-inventory-rescan",
            "ARI-CH-0001",
            inventory["universe_id"],
            inventory["inventory_id"],
            ari_validate._id_list_digest(unit_ids),
            ari_validate._id_list_digest(["ARI-E-0001"]),
        ],
        "cwd": str(project),
        "started_at": "2026-01-01T00:00:05Z",
        "ended_at": "2026-01-01T00:00:06Z",
        "exit_code": 0,
        "timeout_seconds": 30,
        "environment": {"locale": "C.UTF-8"},
        "executor_identity": "test/challenge-inventory-runner",
        "subject_identity": {"snapshot_id": snapshot_id, "root": str(project)},
        "execution_scope": "controlled",
        "side_effects": [],
        "cleanup_result": "not_required",
        "action_classes": ["static_reads"],
        "authorization_basis": "scope.action_policy.static_reads=true",
        "stdout": {
            "path": "evidence/challenge-inventory-rescan.stdout.txt",
            "sha256": inventory_rescan_output_hash,
        },
        "challenge_method": {
            **challenge_common,
            "method_kind": "inventory_rescan",
            "observed_unit_ids": sorted(unit_ids),
            "observed_unit_digest": ari_validate._id_list_digest(unit_ids),
            "observed_edge_ids": ["ARI-E-0001"],
            "observed_edge_digest": ari_validate._id_list_digest(["ARI-E-0001"]),
            "scan_errors": [],
        },
    }
    _seal_challenge_method_contract(run, challenge_inventory_receipt)

    challenge_negative_receipt = json.loads(json.dumps(negative_search_receipt))
    challenge_negative_receipt.update(
        {
            "id": "ARI-V-CH-NEG",
            "claim_ids": [],
            "challenge_id": "ARI-CH-0001",
            "examiner_id": "lane-c/examiner-3",
            "captured_at": "2026-01-01T00:00:07Z",
            "independence_key": "challenge:negative-space-search",
            "query": "omitted inventory units, boundary edges, loaders, registries, and generated entry points",
            "patterns": ["import", "load", "plugin", "registry", "entry", "generate"],
            "tool": {
                "name": "fixture-challenge-negative-search",
                "version": "1",
                "no_match_exit_codes": [0],
            },
            "started_at": "2026-01-01T00:00:06Z",
            "ended_at": "2026-01-01T00:00:07Z",
            "executor_identity": "test/challenge-negative-search-runner",
            "stdout": {
                "path": "evidence/challenge-negative-search.result.json",
                "sha256": "0" * 64,
            },
        }
    )
    for field_name in (
        "invocation_contract",
        "invocation_contract_sha256",
        "invocation_contract_artifact",
        "argv_template",
        "contract_binding",
        "path_binding",
        "result_binding",
    ):
        challenge_negative_receipt.pop(field_name, None)
    challenge_negative_receipt.pop("artifacts", None)
    _seal_negative_search_contract(run, challenge_negative_receipt)
    challenge_negative_receipt["challenge_method"] = {
        **challenge_common,
        "method_kind": "negative_space_search",
        "negative_search_evidence_id": "ARI-V-CH-NEG",
    }
    _seal_challenge_method_contract(run, challenge_negative_receipt)
    _write_json(
        run / "evidence" / "ARI-V-CH-SCAN.json", challenge_inventory_receipt
    )
    _write_json(
        run / "evidence" / "ARI-V-CH-NEG.json", challenge_negative_receipt
    )

    canon_surfaces = []
    for heading in ari_validate.CANON_SURFACE_HEADINGS:
        surface_id = ari_validate._canon_surface_id(heading)
        if heading in _VALIDATOR_DERIVED_HEADINGS:
            record = {
                "surface_id": surface_id,
                "heading": heading,
                "state": "VALIDATOR_DERIVED",
                "claim_ids": [],
                "disagreement_ids": [],
            }
            if heading == "Scope, permissions, and limitations":
                record["scope_sha256"] = scope_hash
                record["scope_summary_sha256"] = ari_validate._scope_surface_summary_digest(
                    scope
                )
            canon_surfaces.append(record)
        elif heading in _BEHAVIOR_HEADINGS:
            canon_surfaces.append(
                {
                    "surface_id": surface_id,
                    "heading": heading,
                    "state": "SUPPORTED",
                    "claim_ids": ["ARI-C-0001"],
                    "disagreement_ids": [],
                }
            )
        else:
            canon_surfaces.append(
                {
                    "surface_id": surface_id,
                    "heading": heading,
                    "state": "NOT_APPLICABLE",
                    "reason": "complete bounded negative search found no separate mechanism",
                    "claim_ids": [_NEGATIVE_SURFACE_CLAIMS[heading]],
                    "disagreement_ids": [],
                }
            )

    sections = {
        "schema": "ari.sections.v1",
        "run_id": "ARI-R-test",
        "inventory_id": inventory["inventory_id"],
        "universe_id": inventory["universe_id"],
        "issue_dispositions": {},
        "canon_surfaces": canon_surfaces,
        "ownership": {item["id"]: "ARI-SEC-001" for item in inventory["items"]},
        "sections": [
            {
                "id": "ARI-SEC-001",
                "title": "Application",
                "status": "examined",
                "required_intensity": "I2",
                "item_ids": [item["id"] for item in inventory["items"]],
                "passes": [
                    {
                        "id": "ARI-P-0001",
                        "lane": "anatomy",
                        "examiner_id": "lane-a/examiner-1",
                        "context_id": "context-anatomy",
                        "model_identity": "model-a",
                        "method_family": "static-structure-trace",
                        "closure_pass": True,
                        "topology": "cross-model-cross-method",
                        "independence": "independent-context",
                        "report_path": "reports/anatomy.md",
                        "report_sha256": anatomy_hash,
                        "packet_path": "packets/anatomy.md",
                        "packet_sha256": anatomy_packet_hash,
                        "snapshot_id": snapshot_id,
                        "unit_ids": unit_ids,
                        "unit_digest": ari_validate._id_list_digest(unit_ids),
                        "claim_dispositions": anatomy_claim_dispositions,
                        "claim_disposition_digest": ari_validate._claim_disposition_digest(
                            anatomy_claim_dispositions
                        ),
                        "intensity": "I2",
                        "boundary_checked": True,
                        "negative_space_checked": True,
                        "sealed_at": "2026-01-01T00:00:00Z",
                    },
                    {
                        "id": "ARI-P-0002",
                        "lane": "physiology",
                        "examiner_id": "lane-b/examiner-2",
                        "context_id": "context-physiology",
                        "model_identity": "model-b",
                        "method_family": "controlled-behavior-trace",
                        "closure_pass": True,
                        "topology": "cross-model-cross-method",
                        "independence": "independent-context",
                        "report_path": "reports/physiology.md",
                        "report_sha256": physiology_hash,
                        "packet_path": "packets/physiology.md",
                        "packet_sha256": physiology_packet_hash,
                        "snapshot_id": snapshot_id,
                        "unit_ids": unit_ids,
                        "unit_digest": ari_validate._id_list_digest(unit_ids),
                        "claim_dispositions": physiology_claim_dispositions,
                        "claim_disposition_digest": ari_validate._claim_disposition_digest(
                            physiology_claim_dispositions
                        ),
                        "intensity": "I2",
                        "boundary_checked": True,
                        "negative_space_checked": True,
                        "sealed_at": "2026-01-01T00:00:01Z",
                    },
                ],
                "boundary": {"inputs": [], "outputs": ["ARI-E-0001"]},
            }
        ],
    }
    _write_json(run / "sections.json", sections)
    claim = {
        "schema": "ari.claim.v1",
        "id": "ARI-C-0001",
        "section_id": "ARI-SEC-001",
        "statement": "The answer function returns 42 under the captured invocation.",
        "assertion_class": "IMPLEMENTATION_BEHAVIOR",
        "subject_class": "PROJECT",
        "material": True,
        "basis": ["STATIC_DIRECT", "OBSERVED_CONTROLLED"],
        "state": "CORROBORATED",
        "applicability": "EXACT",
        "evidence_ids": ["ARI-V-0001", "ARI-V-0002"],
        "depends_on_claims": [],
        "counterevidence_checked": True,
        "examiner_ids": ["lane-a/examiner-1", "lane-b/examiner-2"],
        "conditions": [],
        "limitations": [],
        "endpoint_ids": ["ARI-SEC-001", "EXTERNAL:caller"],
        "surface_ids": [
            ari_validate._canon_surface_id(heading) for heading in sorted(_BEHAVIOR_HEADINGS)
        ],
        "snapshot_id": snapshot_id,
    }
    negative_claims = [
        {
            "schema": "ari.claim.v1",
            "id": claim_id,
            "section_id": "ARI-SEC-001",
            "statement": f"No separate {heading.lower()} mechanism was found in the complete bounded inventory.",
            "assertion_class": "ABSENCE",
            "subject_class": "PROJECT",
            "material": True,
            "basis": ["STATIC_DERIVED"],
            "state": "SUPPORTED",
            "applicability": "EXACT",
            "evidence_ids": ["ARI-V-0004", "ARI-V-0005"],
            "depends_on_claims": [],
            "counterevidence_checked": True,
            "examiner_ids": ["lane-a/examiner-1", "lane-b/examiner-2"],
            "conditions": ["complete frozen inventory universe"],
            "limitations": [
                "computed names",
                "encrypted or encoded payloads",
                "semantic evasion by computed names remains possible",
            ],
            "surface_ids": [ari_validate._canon_surface_id(heading)],
            "snapshot_id": snapshot_id,
        }
        for heading, claim_id in _NEGATIVE_SURFACE_CLAIMS.items()
    ]
    edge = {
        "schema": "ari.edge.v1",
        "id": "ARI-E-0001",
        "source": "ARI-SEC-001",
        "destination": "EXTERNAL:caller",
        "type": "call",
        "conditions": ["captured controlled invocation"],
        "contract_summary": "The external caller invokes the answer function.",
        "applicability": "EXACT",
        "snapshot_id": snapshot_id,
        "state": "RECONCILED",
        "producer": {
            "state": "RECONCILED",
            "claim_ids": ["ARI-C-0001"],
            "evidence_ids": ["ARI-V-0001"],
        },
        "consumer": {
            "state": "RECONCILED",
            "claim_ids": ["ARI-C-0001"],
            "evidence_ids": ["ARI-V-0003"],
        },
    }
    _write_jsonl(run / "claims.jsonl", [claim, *negative_claims])
    _write_jsonl(run / "edges.jsonl", [edge])
    _write_jsonl(run / "disagreements.jsonl", [])
    (run / "CANON.draft.md").write_text(
        _canon_text(
            "ARI-R-test", snapshot_id, inventory["universe_id"], scope_hash, scope
        ),
        encoding="utf-8",
    )
    submission_index = ari_validate.submission_tree_index(run, scope)
    submission_sha256 = ari_validate.submission_tree_digest(submission_index)
    run_document = {
        "schema": "ari.run.v1",
        "run_id": "ARI-R-test",
        "profile": "canon",
        "topology": "cross-model-cross-method",
        "state": "READY_FOR_VALIDATION",
        "status": "READY_FOR_VALIDATION",
        "project": {"id": "project-test", "name": "project", "root": str(project)},
        "root": str(project),
        "options": {
            "classify_vcs": False,
            "derived_output_exclusion": "CANON.md" if publication_in_project else None,
            "intended_output": str(intended_output),
        },
        "methodology": {
            "identity": "ari-skill",
            "managed_install": False,
            "execution_custody": ari_validate.execution_custody(SCRIPTS.parent),
            "update_awareness": {
                "ari_run_checked_for_updates": False,
                "basis": "offline_default",
                "decision": "not_applicable",
                "network_used": False,
                "receipt_sha256": None,
                "status": "unmanaged",
            },
        },
        "scope_sha256": scope_hash,
        "baseline_snapshot_id": snapshot_id,
        "current_snapshot_id": snapshot_id,
        "current_snapshot_sha256": snapshot_hash,
        "ready_at": "2026-01-01T00:00:09Z",
        "updated_at": "2026-01-01T00:00:09Z",
        "ready_snapshot_id": snapshot_id,
        "analysis_staleness": {
            "basis_snapshot_id": snapshot_id,
            "current_snapshot_id": snapshot_id,
            "stale": False,
            "summary": {},
        },
        "readiness": {
            "author_assertion": "artifacts are submitted for strict validation; this is not closure",
            "live_inventory_id": inventory["inventory_id"],
            "live_universe_id": inventory["universe_id"],
            "scope_sha256": scope_hash,
            "snapshot_id": snapshot_id,
            "snapshot_sha256": snapshot_hash,
            "submission_file_count": len(submission_index),
            "submission_sha256": submission_sha256,
            "verified_at": "2026-01-01T00:00:09Z",
        },
        "universe_id": inventory["universe_id"],
        "validation_plan": {"scenarios": [], "results": []},
        "challenge_sweeps": [
            {
                "id": "ARI-CH-0001",
                "examiner_id": "lane-c/examiner-3",
                "context_id": "context-challenge",
                "model_identity": "model-c",
                "topology": "cross-model-cross-method",
                "independence": "independent-context",
                "sealed_at": "2026-01-01T00:00:08Z",
                "snapshot_id": snapshot_id,
                "method_evidence_ids": ["ARI-V-CH-SCAN", "ARI-V-CH-NEG"],
                "methods": ["inventory_rescan", "negative_space_search"],
                "new_units": 0,
                "new_edges": 0,
                "new_unit_ids": [],
                "new_edge_ids": [],
                "unit_ids": unit_ids,
                "unit_digest": ari_validate._id_list_digest(unit_ids),
                "edge_ids": ["ARI-E-0001"],
                "edge_digest": ari_validate._id_list_digest(["ARI-E-0001"]),
                "discoveries_integrated": 0,
                "universe_id": inventory["universe_id"],
                "input_universe_id": inventory["universe_id"],
                "resulting_universe_id": inventory["universe_id"],
                "input_inventory_id": inventory["inventory_id"],
                "resulting_inventory_id": inventory["inventory_id"],
                "report_path": "reports/challenge.md",
                "report_sha256": challenge_hash,
                "packet_path": "packets/challenge.md",
                "packet_sha256": challenge_packet_hash,
            }
        ],
    }
    _write_json(run / "run.json", run_document)
    return run, project


class ValidateRunTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.run, self.project = make_closed_run(Path(self.temporary.name))

    def validate(self, *, strict: bool = True) -> ari_validate.ValidationResult:
        return ari_validate.validate_run(self.run, strict=strict)

    def test_managed_update_gate_requires_the_bound_receipt_bytes(self) -> None:
        receipt_path = self.run / "declared" / "update-preflight.json"
        receipt_path.parent.mkdir(exist_ok=True)
        receipt = {
            "checked_at": "2026-07-16T12:00:00Z",
            "mode": "online",
            "network": {"freshness": "remote-verified", "used": True},
            "result": {"reason": "UP_TO_DATE", "status": "up_to_date"},
            "schema": "ari.update-preflight.v1",
        }
        receipt_path.write_text(
            json.dumps(receipt, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        digest = _hash_bytes(receipt_path.read_bytes())
        run = {
            "methodology": {
                "managed_install": True,
                "execution_custody": ari_validate.execution_custody(SCRIPTS.parent),
                "update_awareness": {
                    "ari_run_checked_for_updates": True,
                    "basis": "verified_preflight_receipt",
                    "checked_at": receipt["checked_at"],
                    "decision": "continue_without_update",
                    "mode": "online",
                    "network_freshness": "remote-verified",
                    "network_used": True,
                    "receipt": {
                        "path": "declared/update-preflight.json",
                        "schema": "ari.update-preflight.v1",
                        "sha256": digest,
                    },
                    "receipt_sha256": digest,
                    "status": "up_to_date",
                },
            }
        }
        recorder = ari_validate._Recorder()
        coverage = ari_validate._methodology_update_gate(
            self.run,
            run,
            True,
            recorder,
        )
        self.assertTrue(coverage["preflight_bound"])
        self.assertEqual(recorder.errors, [])

        receipt_path.write_text("{}\n", encoding="utf-8")
        recorder = ari_validate._Recorder()
        coverage = ari_validate._methodology_update_gate(
            self.run,
            run,
            True,
            recorder,
        )
        self.assertFalse(coverage["preflight_bound"])
        self.assertTrue(any("sha256 mismatch" in error for error in recorder.errors))

    def test_execution_payload_and_install_mutation_after_start_fail_closure(self) -> None:
        skill = Path(self.temporary.name) / "executing-ari"
        skill.mkdir()
        payload = skill / "payload.txt"
        payload.write_text("version one\n", encoding="utf-8")
        manifest = {
            "algorithm": "sha256",
            "files": {"payload.txt": _hash_bytes(payload.read_bytes())},
            "schema": "ari.payload-manifest.v1",
        }
        _write_json(skill / "payload.manifest.json", manifest)
        metadata = skill / ".ari-install.json"
        metadata.write_text(
            '{"schema":"ari.install.v1","skill":"ari","version":1}\n',
            encoding="utf-8",
        )
        capture = ari_validate.execution_custody
        recorded = capture(skill)
        self.rewrite(
            "run.json",
            lambda value: value["methodology"].__setitem__(
                "execution_custody", recorded
            ),
        )

        with mock.patch.object(
            ari_validate,
            "execution_custody",
            side_effect=lambda _root: capture(skill),
        ):
            self.assertTrue(self.validate().ok)

            payload.write_text("version two\n", encoding="utf-8")
            result = self.validate()
            self.assertFalse(result.ok)
            self.assertTrue(
                any("execution payload/install custody differs" in error for error in result.errors),
                result.errors,
            )

            payload.write_text("version one\n", encoding="utf-8")
            self.assertTrue(self.validate().ok)
            metadata.write_text(
                '{"schema":"ari.install.v1","skill":"ari","version":2}\n',
                encoding="utf-8",
            )
            result = self.validate()
            self.assertFalse(result.ok)
            self.assertTrue(
                any("execution payload/install custody differs" in error for error in result.errors),
                result.errors,
            )

    def test_terminal_brief_heading_laundering_fails_closure(self) -> None:
        draft = self.run / "CANON.draft.md"
        draft.write_text(
            draft.read_text(encoding="utf-8").replace("### TL;DR", "### Summary", 1),
            encoding="utf-8",
        )
        self.rebind_submission()
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any("five exact terminal briefing H3 blocks" in error for error in result.errors),
            result.errors,
        )

    def test_terminal_mermaid_compact_lr_baseline_passes_readability_gate(self) -> None:
        result = self.validate()
        self.assertTrue(result.ok, result.errors)
        self.assertFalse(
            any("Mermaid source-level readability gate" in error for error in result.errors)
        )

    def test_terminal_mermaid_wide_lr_fails_source_readability_gate(self) -> None:
        self.replace_primary_mermaid(
            "flowchart LR\n"
            "  A[Caller] --> B[Boundary] --> C[Router] --> D[Worker] --> E[Store]"
        )
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any("horizontal LR is limited to 4 nodes/3 links" in error for error in result.errors),
            result.errors,
        )

    def test_terminal_mermaid_oversized_node_set_fails_source_readability_gate(self) -> None:
        lines = ["flowchart TB"]
        lines.extend(
            f"  N{index}[Node {index}] --> N{index + 1}[Node {index + 1}]"
            for index in range(12)
        )
        self.replace_primary_mermaid("\n".join(lines))
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any("13 major nodes" in error for error in result.errors),
            result.errors,
        )

    def test_terminal_mermaid_long_label_fails_source_readability_gate(self) -> None:
        self.replace_primary_mermaid(
            "flowchart TB\n  A[" + ("excessively-wide-label-" * 4) + "] --> B[Result]"
        )
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any("labels must be at most 64 characters" in error for error in result.errors),
            result.errors,
        )

    def test_terminal_mermaid_unwrapped_label_line_fails_readability_gate(self) -> None:
        self.replace_primary_mermaid(
            "flowchart TB\n  A[This label stays on one overly wide line] --> B[Result]"
        )
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any("visible label lines must be at most 32 characters" in error for error in result.errors),
            result.errors,
        )

    def test_terminal_mermaid_sequence_over_six_participants_fails(self) -> None:
        self.replace_primary_mermaid(
            "sequenceDiagram\n"
            "  participant A\n  participant B\n  participant C\n"
            "  participant D\n  participant E\n  participant F\n"
            "  participant G\n  A->>G: bounded request"
        )
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any("7 participants" in error and "6 or fewer" in error for error in result.errors),
            result.errors,
        )

    def replace_primary_mermaid(self, source: str) -> None:
        draft = self.run / "CANON.draft.md"
        replaced, count = re.subn(
            r"```mermaid\n.*?\n```",
            "```mermaid\n" + source + "\n```",
            draft.read_text(encoding="utf-8"),
            count=1,
            flags=re.DOTALL,
        )
        self.assertEqual(count, 1)
        draft.write_text(replaced, encoding="utf-8")
        self.rebind_submission()

    def rewrite(self, name: str, mutate) -> None:
        path = self.run / name
        value = json.loads(path.read_text(encoding="utf-8"))
        mutate(value)
        _write_json(path, value)

    def bind_current_snapshot(self) -> None:
        snapshot_hash = _hash_bytes((self.run / "snapshot.json").read_bytes())
        def bind(value):
            value["current_snapshot_sha256"] = snapshot_hash
            if isinstance(value.get("readiness"), dict):
                value["readiness"]["snapshot_sha256"] = snapshot_hash

        self.rewrite("run.json", bind)

    def rebind_submission(self) -> None:
        scope = json.loads((self.run / "scope.json").read_text(encoding="utf-8"))
        submission_index = ari_validate.submission_tree_index(self.run, scope)
        submission_sha256 = ari_validate.submission_tree_digest(submission_index)

        def bind(value):
            value["readiness"]["submission_file_count"] = len(submission_index)
            value["readiness"]["submission_sha256"] = submission_sha256

        self.rewrite("run.json", bind)

    def rewrite_scope(self, mutate) -> None:
        scope = json.loads((self.run / "scope.json").read_text(encoding="utf-8"))
        prior_scope = json.loads(json.dumps(scope))
        prior_scope_hash = _hash_bytes((self.run / "scope.json").read_bytes())
        mutate(scope)
        scope_hash = _write_json(self.run / "scope.json", scope)
        snapshot = json.loads((self.run / "snapshot.json").read_text(encoding="utf-8"))
        snapshot["scope_sha256"] = scope_hash
        snapshot_hash = _write_json(self.run / "snapshot.json", snapshot)
        run = json.loads((self.run / "run.json").read_text(encoding="utf-8"))
        run["scope_sha256"] = scope_hash
        run["current_snapshot_sha256"] = snapshot_hash
        readiness = run.get("readiness")
        if isinstance(readiness, dict):
            readiness["scope_sha256"] = scope_hash
            readiness["snapshot_sha256"] = snapshot_hash
            custody = readiness.get("custody")
            if isinstance(custody, dict):
                custody["scope_sha256"] = scope_hash
                custody["snapshot_sha256"] = snapshot_hash
        _write_json(self.run / "run.json", run)
        sections = json.loads((self.run / "sections.json").read_text(encoding="utf-8"))
        scope_surface_id = ari_validate._canon_surface_id("Scope, permissions, and limitations")
        for surface in sections.get("canon_surfaces", []):
            if surface.get("surface_id") == scope_surface_id:
                surface["scope_sha256"] = scope_hash
                surface["scope_summary_sha256"] = ari_validate._scope_surface_summary_digest(
                    scope
                )
        _write_json(self.run / "sections.json", sections)
        canon = self.run / "CANON.draft.md"
        canon.write_text(
            canon.read_text(encoding="utf-8").replace(
                ari_validate._scope_surface_markdown(prior_scope, prior_scope_hash),
                ari_validate._scope_surface_markdown(scope, scope_hash),
            ),
            encoding="utf-8",
        )

    def install_imaged_external_root(
        self,
        root_id: str = "worker",
        *,
        captured_at: str = "2026-01-01T00:00:00Z",
        receipt_ttl_seconds: int | None = None,
        add_receipt: bool = True,
        add_dependency: bool = True,
    ) -> Path:
        external = Path(self.temporary.name) / f"external-{root_id}"
        external.mkdir()
        _write(external / "service.json", b'{"service":"worker"}\n')
        inventory = ari_inventory.scan_inventory(
            external,
            classify_vcs=False,
            captured_at=captured_at,
        )
        imported = self.run / "external-roots" / root_id / "inventory.json"
        custody_hash = _write_json(imported, inventory)

        def add_root(scope: dict[str, object]) -> None:
            root_model = scope["root_model"]
            assert isinstance(root_model, dict)
            external_roots = root_model["external_roots"]
            assert isinstance(external_roots, list)
            external_roots.append(
                {
                    "id": root_id,
                    "locator": inventory["root"],
                    "representation": "SEPARATELY_IMAGED",
                    "inventory_id": inventory["inventory_id"],
                    "universe_id": inventory["universe_id"],
                    "custody": {
                        "path": f"external-roots/{root_id}/inventory.json",
                        "sha256": custody_hash,
                    },
                }
            )

        self.rewrite_scope(add_root)

        evidence_id = f"ARI-V-{root_id}-image-capture"
        limitation = (
            f"External filesystem inventory is represented only as of {captured_at}; "
            "it is not evidence of live/current state or runtime behavior."
        )
        if add_receipt:
            capture_artifact_hash = _write(
                self.run / "evidence" / f"{root_id}.image-capture.txt",
                (
                    f"Scanner custody binds {root_id} inventory bytes and identities "
                    f"as of {captured_at}.\n"
                ).encode("utf-8"),
            )
            receipt = {
                "schema": "ari.evidence.v1",
                "id": evidence_id,
                "claim_ids": ["ARI-C-0001"] if add_dependency else [],
                "snapshot_id": "ARI-SNAP-test",
                "kind": "attestation",
                "examiner_id": "lane-c/external-image-scanner",
                "captured_at": captured_at,
                "independence_key": f"attestation:{root_id}-image-capture",
                "applicability": "EXACT",
                "conditions": [],
                "limitations": [limitation],
                "issuer": "fixture/external-image-scanner",
                "represented_intent": (
                    "The exact imported inventory bytes represent the external "
                    f"filesystem root only as of {captured_at}."
                ),
                "direct_evidence_unavailable_reason": (
                    "The captured inventory does not establish live state or runtime behavior."
                ),
                "represented_external_root": {
                    "id": root_id,
                    "locator": inventory["root"],
                },
                "captured_external_inventory": {
                    "path": f"external-roots/{root_id}/inventory.json",
                    "sha256": custody_hash,
                    "inventory_id": inventory["inventory_id"],
                    "universe_id": inventory["universe_id"],
                    "root": inventory["root"],
                    "captured_at": captured_at,
                },
                "artifacts": [
                    {
                        "path": f"evidence/{root_id}.image-capture.txt",
                        "sha256": capture_artifact_hash,
                    }
                ],
            }
            if receipt_ttl_seconds is not None:
                receipt["ttl_seconds"] = receipt_ttl_seconds
            _write_json(self.run / "evidence" / f"{evidence_id}.json", receipt)

        if add_dependency:
            claims_path = self.run / "claims.jsonl"
            claims = _read_jsonl(claims_path)
            claim = claims[0]
            if add_receipt:
                claim["evidence_ids"].append(evidence_id)
                claim["basis"].append("EXTERNAL_ATTESTED")
                claim["examiner_ids"].append("lane-c/external-image-scanner")
            claim["assertion_class"] = "EXTERNAL_STATE"
            claim["subject_class"] = "EXTERNAL_ACTOR"
            claim["state"] = "SUPPORTED"
            claim["statement"] = (
                f"The represented external root {root_id} has the captured filesystem "
                f"inventory only as of {captured_at}."
            )
            claim["external_root_ids"] = [root_id]
            claim["external_root_as_of"] = {root_id: captured_at}
            claim["limitations"].append(limitation)
            _write_jsonl(claims_path, claims)
        self.declare_status("CURRENT / QUALIFIED")
        return imported

    def install_opaque_external_root(self, *, expires_at: str = "2026-12-31T00:00:00Z") -> None:
        root_id = "billing"
        locator = "https://billing.example.invalid"
        limitation = "Billing behavior is represented by a current owner attestation, not direct inspection."
        attestation_hash = _write(
            self.run / "evidence" / "billing.attestation.txt",
            b"The billing owner attests that the represented interface accepts invoice requests.\n",
        )
        receipt = {
            "schema": "ari.evidence.v1",
            "id": "ARI-V-billing-root",
            "claim_ids": ["ARI-C-0001"],
            "snapshot_id": "ARI-SNAP-test",
            "kind": "attestation",
            "examiner_id": "lane-d/external-owner",
            "captured_at": "2026-01-01T00:00:03Z",
            "expires_at": expires_at,
            "independence_key": "attestation:billing-root",
            "applicability": "EXACT",
            "conditions": [],
            "limitations": [limitation],
            "issuer": "fixture/billing-owner",
            "represented_intent": "The represented billing interface accepts invoice requests.",
            "direct_evidence_unavailable_reason": "The external root was outside the authorized filesystem boundary.",
            "represented_external_root": {"id": root_id, "locator": locator},
            "artifacts": [
                {
                    "path": "evidence/billing.attestation.txt",
                    "sha256": attestation_hash,
                }
            ],
        }
        _write_json(self.run / "evidence" / "ARI-V-billing-root.json", receipt)
        claims_path = self.run / "claims.jsonl"
        claims = [
            json.loads(line)
            for line in claims_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        claim = claims[0]
        claim["evidence_ids"].append("ARI-V-billing-root")
        claim["basis"].append("EXTERNAL_ATTESTED")
        claim["examiner_ids"].append("lane-d/external-owner")
        claim["limitations"].append(limitation)
        claim["external_root_ids"] = [root_id]
        _write_jsonl(claims_path, claims)

        def add_root(scope: dict[str, object]) -> None:
            root_model = scope["root_model"]
            assert isinstance(root_model, dict)
            external_roots = root_model["external_roots"]
            assert isinstance(external_roots, list)
            external_roots.append(
                {
                    "attestation_required": True,
                    "id": root_id,
                    "locator": locator,
                    "representation": "OPAQUE_ATTESTED",
                }
            )

        self.rewrite_scope(add_root)
        self.declare_status("CURRENT / QUALIFIED")

    def declare_status(self, status: str) -> None:
        path = self.run / "CANON.draft.md"
        text = path.read_text(encoding="utf-8")
        text = text.replace("ARI status: `CURRENT / CLOSED`", f"ARI status: `{status}`")
        path.write_text(text, encoding="utf-8")

    def replace_coverage_count(self, dimension: str, before: str, after: str) -> None:
        path = self.run / "CANON.draft.md"
        text = path.read_text(encoding="utf-8")
        text = text.replace(f"- {dimension}: {before}", f"- {dimension}: {after}")
        path.write_text(text, encoding="utf-8")

    def rewrite_examiner_bytes(
        self,
        record: dict[str, object],
        *,
        section_id: str,
        profile: str,
        topology: str,
        universe_id: str,
        inventory_id: str,
        lane: str | None = None,
    ) -> None:
        unit_ids = list(record["unit_ids"])
        for kind, path_field, hash_field in (
            ("report", "report_path", "report_sha256"),
            ("packet", "packet_path", "packet_sha256"),
        ):
            record[hash_field] = _write(
                self.run / str(record[path_field]),
                _examiner_artifact(
                    kind,
                    pass_id=str(record["id"]),
                    run_id="ARI-R-test",
                    snapshot_id="ARI-SNAP-test",
                    profile=profile,
                    topology=topology,
                    universe_id=universe_id,
                    inventory_id=inventory_id,
                    section_id=section_id,
                    examiner_id=str(record["examiner_id"]),
                    context_id=str(record["context_id"]),
                    model_identity=str(record["model_identity"]),
                    lane=lane or str(record["lane"]),
                    unit_ids=unit_ids,
                    claim_dispositions=(
                        list(record.get("claim_dispositions", []))
                        if kind == "report" and record.get("closure_pass") is True
                        else None
                    ),
                    method_evidence_ids=(
                        list(record.get("method_evidence_ids", []))
                        if kind == "report" and (lane or record.get("lane")) == "challenge"
                        else None
                    ),
                ),
            )

    def relabel_profile(self, profile: str, *, topology: str = "cross-model-cross-method") -> None:
        scope = json.loads((self.run / "scope.json").read_text(encoding="utf-8"))
        scope.update({"profile": profile, "topology": topology})
        scope_hash = _write_json(self.run / "scope.json", scope)
        snapshot = json.loads((self.run / "snapshot.json").read_text(encoding="utf-8"))
        snapshot.update({"profile": profile, "scope_sha256": scope_hash, "topology": topology})
        snapshot_hash = _write_json(self.run / "snapshot.json", snapshot)
        sections = json.loads((self.run / "sections.json").read_text(encoding="utf-8"))
        for pass_record in sections["sections"][0]["passes"]:
            pass_record["topology"] = topology
            self.rewrite_examiner_bytes(
                pass_record,
                section_id="ARI-SEC-001",
                profile=profile,
                topology=topology,
                universe_id=sections["universe_id"],
                inventory_id=sections["inventory_id"],
            )
        _write_json(self.run / "sections.json", sections)
        run = json.loads((self.run / "run.json").read_text(encoding="utf-8"))
        run.update(
            {
                "current_snapshot_sha256": snapshot_hash,
                "profile": profile,
                "scope_sha256": scope_hash,
                "topology": topology,
            }
        )
        challenge = run["challenge_sweeps"][-1]
        challenge["topology"] = topology
        self.rewrite_examiner_bytes(
            challenge,
            section_id="ARI-ALL",
            profile=profile,
            topology=topology,
            universe_id=run["universe_id"],
            inventory_id=sections["inventory_id"],
            lane="challenge",
        )
        _write_json(self.run / "run.json", run)
        canon = self.run / "CANON.draft.md"
        canon.write_text(
            canon.read_text(encoding="utf-8")
            .replace("Profile: `canon`", f"Profile: `{profile}`")
            .replace("Topology: `cross-model-cross-method`", f"Topology: `{topology}`"),
            encoding="utf-8",
        )

    def make_survey(self) -> None:
        scope = json.loads((self.run / "scope.json").read_text(encoding="utf-8"))
        scope.update({"profile": "survey", "topology": "solo-single"})
        scope_hash = _write_json(self.run / "scope.json", scope)

        snapshot = json.loads((self.run / "snapshot.json").read_text(encoding="utf-8"))
        snapshot.update(
            {
                "profile": "survey",
                "scope_sha256": scope_hash,
                "topology": "solo-single",
            }
        )
        snapshot_hash = _write_json(self.run / "snapshot.json", snapshot)

        sections = json.loads((self.run / "sections.json").read_text(encoding="utf-8"))
        section = sections["sections"][0]
        section["passes"] = section["passes"][:1]
        section["passes"][0].update({"intensity": "I1", "topology": "solo-single"})
        section["required_intensity"] = "I1"
        unit_ids = list(section["item_ids"])
        artifact_identity = {
            "run_id": "ARI-R-test",
            "snapshot_id": snapshot["snapshot_id"],
            "profile": "survey",
            "topology": "solo-single",
            "universe_id": sections["universe_id"],
            "inventory_id": sections["inventory_id"],
            "unit_ids": unit_ids,
        }
        section["passes"][0]["report_sha256"] = _write(
            self.run / "reports" / "anatomy.md",
            _examiner_artifact(
                "report",
                pass_id="ARI-P-0001",
                **artifact_identity,
                section_id="ARI-SEC-001",
                examiner_id="lane-a/examiner-1",
                context_id="context-anatomy",
                model_identity="model-a",
                lane="anatomy",
            ),
        )
        section["passes"][0]["packet_sha256"] = _write(
            self.run / "packets" / "anatomy.md",
            _examiner_artifact(
                "packet",
                pass_id="ARI-P-0001",
                **artifact_identity,
                section_id="ARI-SEC-001",
                examiner_id="lane-a/examiner-1",
                context_id="context-anatomy",
                model_identity="model-a",
                lane="anatomy",
            ),
        )
        _write_json(self.run / "sections.json", sections)

        run = json.loads((self.run / "run.json").read_text(encoding="utf-8"))
        run.update(
            {
                "challenge_sweeps": [],
                "current_snapshot_sha256": snapshot_hash,
                "profile": "survey",
                "scope_sha256": scope_hash,
                "topology": "solo-single",
                "validation_plan": {
                    "challenge_sweep": {
                        "applicable": False,
                        "closure_evidence": False,
                        "optional_same_lane": True,
                        "required": False,
                    },
                    "final_zero_yield_challenge_sweep_required": False,
                    "scenarios": [],
                    "results": [],
                },
            }
        )
        _write_json(self.run / "run.json", run)

        canon = self.run / "CANON.draft.md"
        canon.write_text(
            canon.read_text(encoding="utf-8")
            .replace("ARI status: `CURRENT / CLOSED`", "ARI status: `DRAFT`")
            .replace("Profile: `canon`", "Profile: `survey`")
            .replace("Topology: `cross-model-cross-method`", "Topology: `solo-single`")
            .replace("- Overlap: 1/1", "- Overlap: 0/0"),
            encoding="utf-8",
        )

    def rebind_inventory(self, inventory: dict[str, object], *, git_head: str | None = None) -> None:
        inventory_hash = _write_json(self.run / "inventory.json", inventory)
        snapshot = json.loads((self.run / "snapshot.json").read_text(encoding="utf-8"))
        snapshot_id = snapshot["snapshot_id"]
        _write_json(self.run / "snapshots" / snapshot_id / "inventory.json", inventory)
        snapshot.update(
            {
                "files": [
                    {"path": item["path"], "sha256": item["sha256"]}
                    for item in inventory["items"]
                    if item.get("kind") == "file" and isinstance(item.get("sha256"), str)
                ],
                "inventory_id": inventory["inventory_id"],
                "universe_id": inventory["universe_id"],
            }
        )
        snapshot["inventory"].update(
            {"id": inventory["inventory_id"], "sha256": inventory_hash}
        )
        if git_head is not None:
            snapshot["git_head"] = git_head
            snapshot["freshness"]["current_git_head"] = git_head
        snapshot_hash = _write_json(self.run / "snapshot.json", snapshot)

        sections = json.loads((self.run / "sections.json").read_text(encoding="utf-8"))
        item_ids = [item["id"] for item in inventory["items"]]
        sections.update(
            {
                "inventory_id": inventory["inventory_id"],
                "universe_id": inventory["universe_id"],
                "ownership": {item_id: "ARI-SEC-001" for item_id in item_ids},
            }
        )
        sections["sections"][0]["item_ids"] = item_ids
        for pass_record in sections["sections"][0]["passes"]:
            pass_record["unit_ids"] = item_ids
            pass_record["unit_digest"] = ari_validate._id_list_digest(item_ids)
            for kind, path_field, hash_field in (
                ("report", "report_path", "report_sha256"),
                ("packet", "packet_path", "packet_sha256"),
            ):
                pass_record[hash_field] = _write(
                    self.run / pass_record[path_field],
                    _examiner_artifact(
                        kind,
                        pass_id=pass_record["id"],
                        run_id="ARI-R-test",
                        snapshot_id=snapshot_id,
                        profile="canon",
                        topology="cross-model-cross-method",
                        universe_id=inventory["universe_id"],
                        inventory_id=inventory["inventory_id"],
                        section_id="ARI-SEC-001",
                        examiner_id=pass_record["examiner_id"],
                        context_id=pass_record["context_id"],
                        model_identity=pass_record["model_identity"],
                        lane=pass_record["lane"],
                        unit_ids=item_ids,
                        claim_dispositions=(
                            pass_record["claim_dispositions"] if kind == "report" else None
                        ),
                    ),
                )
        _write_json(self.run / "sections.json", sections)

        run = json.loads((self.run / "run.json").read_text(encoding="utf-8"))
        old_universe = run["universe_id"]
        run["universe_id"] = inventory["universe_id"]
        run["current_snapshot_sha256"] = snapshot_hash
        if isinstance(run.get("readiness"), dict):
            run["readiness"]["snapshot_sha256"] = snapshot_hash
            run["readiness"]["live_inventory_id"] = inventory["inventory_id"]
            run["readiness"]["live_universe_id"] = inventory["universe_id"]
        challenge = run["challenge_sweeps"][-1]
        challenge["universe_id"] = inventory["universe_id"]
        challenge["input_universe_id"] = inventory["universe_id"]
        challenge["resulting_universe_id"] = inventory["universe_id"]
        challenge["input_inventory_id"] = inventory["inventory_id"]
        challenge["resulting_inventory_id"] = inventory["inventory_id"]
        challenge["unit_ids"] = item_ids
        challenge["unit_digest"] = ari_validate._id_list_digest(item_ids)
        challenge["edge_ids"] = ["ARI-E-0001"]
        challenge["edge_digest"] = ari_validate._id_list_digest(["ARI-E-0001"])
        for kind, path_field, hash_field in (
            ("report", "report_path", "report_sha256"),
            ("packet", "packet_path", "packet_sha256"),
        ):
            challenge[hash_field] = _write(
                self.run / challenge[path_field],
                _examiner_artifact(
                    kind,
                    pass_id=challenge["id"],
                    run_id="ARI-R-test",
                    snapshot_id=snapshot_id,
                    profile="canon",
                    topology="cross-model-cross-method",
                    universe_id=inventory["universe_id"],
                    inventory_id=inventory["inventory_id"],
                    section_id="ARI-ALL",
                    examiner_id=challenge["examiner_id"],
                    context_id=challenge["context_id"],
                    model_identity=challenge["model_identity"],
                    lane="challenge",
                    unit_ids=item_ids,
                    method_evidence_ids=(
                        list(challenge["method_evidence_ids"])
                        if kind == "report"
                        else None
                    ),
                ),
            )
        _write_json(self.run / "run.json", run)
        for evidence_id in ("ARI-V-0004", "ARI-V-0005", "ARI-V-CH-NEG"):
            negative_path = self.run / "evidence" / f"{evidence_id}.json"
            negative = json.loads(negative_path.read_text(encoding="utf-8"))
            negative["searched_universe_id"] = inventory["universe_id"]
            negative["searched_paths"] = [item["path"] for item in inventory["items"]]
            negative["searched_paths_sha256"] = ari_validate._ordered_string_list_digest(
                negative["searched_paths"]
            )
            negative["argv"] = [
                negative["argv"][0],
                negative["query"],
                inventory["universe_id"],
                *negative["patterns"],
            ]
            negative["pattern_binding"] = {
                "mode": "argv",
                "argv_indices": list(range(3, 3 + len(negative["patterns"]))),
            }
            _seal_negative_search_contract(self.run, negative)
            if evidence_id == "ARI-V-CH-NEG":
                method = negative["challenge_method"]
                method.update(
                    {
                        "input_universe_id": inventory["universe_id"],
                        "resulting_universe_id": inventory["universe_id"],
                        "input_inventory_id": inventory["inventory_id"],
                        "resulting_inventory_id": inventory["inventory_id"],
                        "input_unit_ids": sorted(item_ids),
                        "input_unit_digest": ari_validate._id_list_digest(item_ids),
                    }
                )
                _seal_challenge_method_contract(self.run, negative)
            _write_json(negative_path, negative)
        scan_path = self.run / "evidence" / "ARI-V-CH-SCAN.json"
        scan = json.loads(scan_path.read_text(encoding="utf-8"))
        scan["argv"] = [
            "fixture-inventory-rescan",
            "ARI-CH-0001",
            inventory["universe_id"],
            inventory["inventory_id"],
            ari_validate._id_list_digest(item_ids),
            ari_validate._id_list_digest(["ARI-E-0001"]),
        ]
        scan_method = scan["challenge_method"]
        scan_method.update(
            {
                "input_universe_id": inventory["universe_id"],
                "resulting_universe_id": inventory["universe_id"],
                "input_inventory_id": inventory["inventory_id"],
                "resulting_inventory_id": inventory["inventory_id"],
                "input_unit_ids": sorted(item_ids),
                "input_unit_digest": ari_validate._id_list_digest(item_ids),
                "observed_unit_ids": sorted(item_ids),
                "observed_unit_digest": ari_validate._id_list_digest(item_ids),
            }
        )
        _seal_challenge_method_contract(self.run, scan)
        _write_json(scan_path, scan)
        canon = self.run / "CANON.draft.md"
        canon.write_text(
            canon.read_text(encoding="utf-8").replace(old_universe, inventory["universe_id"]),
            encoding="utf-8",
        )
        self.rebind_submission()

    def test_closed_run_emits_separate_integer_denominators(self) -> None:
        result = self.validate()
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.status, "CURRENT_CLOSED")
        self.assertEqual(result.coverage["schema"], "ari.coverage.v1")
        validation = json.loads((self.run / "validation.json").read_text(encoding="utf-8"))
        self.assertEqual(validation["schema"], "ari.validation.v1")
        self.assertEqual(validation["status"], "CURRENT_CLOSED")
        disposition = result.coverage["coverage"]["disposition"]
        self.assertGreater(disposition["denominator"], 0)
        self.assertEqual(disposition["numerator"], disposition["denominator"])
        serialized = json.dumps(result.coverage).lower()
        self.assertNotIn("truth_percent", serialized)
        self.assertNotIn("global_percentage", serialized)

    def test_current_closure_requires_exact_ready_lifecycle_state(self) -> None:
        self.rewrite(
            "run.json",
            lambda value: value.update({"state": "banana", "status": "banana"}),
        )
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("exact state=status=READY_FOR_VALIDATION" in error for error in result.errors))

    def test_stale_analysis_cannot_be_masked_by_ready_state(self) -> None:
        self.rewrite(
            "run.json",
            lambda value: value["analysis_staleness"].__setitem__("stale", True),
        )
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertEqual(result.status, "STALE")
        self.assertTrue(any("analysis remains stale" in error for error in result.errors))

    def test_post_ready_authored_edit_requires_explicit_submission_reseal(self) -> None:
        _write(self.run / "questions.md", b"# Owner questions\n\nNone remain for this fixture.\n")
        stale = self.validate()
        self.assertFalse(stale.ok)
        self.assertTrue(any("submission_sha256" in error for error in stale.errors))
        self.rebind_submission()
        resealed = self.validate()
        self.assertTrue(resealed.ok, resealed.errors)

    def test_canon_surface_cannot_reuse_unrelated_claim_citation(self) -> None:
        heading = _NEGATIVE_HEADINGS[0]
        surface_id = ari_validate._canon_surface_id(heading)

        def mutate(value):
            surface = next(
                record for record in value["canon_surfaces"] if record["surface_id"] == surface_id
            )
            surface["claim_ids"] = ["ARI-C-0001"]

        self.rewrite("sections.json", mutate)
        canon = self.run / "CANON.draft.md"
        canon.write_text(
            canon.read_text(encoding="utf-8").replace(
                f"[{_NEGATIVE_SURFACE_CLAIMS[heading]}]", "[ARI-C-0001]"
            ),
            encoding="utf-8",
        )
        self.rebind_submission()
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any("does not declare this exact surface" in error for error in result.errors),
            result.errors,
        )

    def test_frozen_runtime_ttl_default_applies_when_receipt_omits_ttl(self) -> None:
        self.rewrite_scope(
            lambda value: value["analysis_policy"]["ttl"].__setitem__(
                "runtime_receipt_seconds", 1
            )
        )
        self.rebind_submission()
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any("ARI-V-0002" in error and "expired" in error for error in result.errors),
            result.errors,
        )

    def test_runtime_ttl_type_and_maximum_are_enforced(self) -> None:
        receipt_path = self.run / "evidence" / "ARI-V-0002.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        receipt["ttl_seconds"] = "forever"
        _write_json(receipt_path, receipt)
        self.rebind_submission()
        malformed = self.validate()
        self.assertTrue(any("ttl_seconds must be a non-negative integer" in error for error in malformed.errors))

        receipt["ttl_seconds"] = 31_536_001
        _write_json(receipt_path, receipt)
        self.rebind_submission()
        excessive = self.validate()
        self.assertTrue(any("exceeds frozen runtime_receipt_seconds maximum" in error for error in excessive.errors))

    def test_external_ttl_default_applies_to_attestation_without_expiry(self) -> None:
        self.rewrite_scope(
            lambda value: value["analysis_policy"]["ttl"].__setitem__(
                "external_receipt_seconds", 1
            )
        )
        self.rebind_submission()
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any("ARI-V-0003" in error and "expired" in error for error in result.errors),
            result.errors,
        )

    def test_negative_search_requires_exact_structured_search_custody(self) -> None:
        receipt_path = self.run / "evidence" / "ARI-V-0004.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        receipt.pop("patterns")
        receipt["searched_paths"] = ["src/app.py"]
        _write_json(receipt_path, receipt)
        self.rebind_submission()
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("negative_search patterns" in error for error in result.errors))
        self.assertTrue(any("searched_paths must exactly equal" in error for error in result.errors))

    def test_negative_search_rejects_arbitrary_command_substitution_after_reseal(self) -> None:
        receipt_path = self.run / "evidence" / "ARI-V-0004.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        receipt["argv_template"][0] = "/usr/bin/printf"
        _reseal_negative_search_artifacts(self.run, receipt)
        _write_json(receipt_path, receipt)
        self.rebind_submission()

        result = self.validate()

        self.assertFalse(result.ok)
        self.assertTrue(
            any("tool.name does not equal argv[0] basename" in error for error in result.errors),
            result.errors,
        )

    def test_negative_search_rejects_rehashed_missing_pattern_and_error_exit(self) -> None:
        receipt_path = self.run / "evidence" / "ARI-V-0004.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        pattern_index = receipt["pattern_binding"]["argv_indices"][-1]
        receipt["argv_template"][pattern_index] = "unrelated-token"
        receipt["exit_code"] = 2
        receipt["tool"]["no_match_exit_codes"] = [2]
        _reseal_negative_search_artifacts(self.run, receipt)
        _write_json(receipt_path, receipt)
        self.rebind_submission()

        result = self.validate()

        self.assertFalse(result.ok)
        self.assertTrue(
            any("argv pattern binding is not exact" in error for error in result.errors),
            result.errors,
        )
        self.assertTrue(
            any("no_match_exit_codes" in error for error in result.errors),
            result.errors,
        )

    def test_negative_search_invocation_artifact_tamper_blocks(self) -> None:
        receipt = json.loads(
            (self.run / "evidence" / "ARI-V-0004.json").read_text(encoding="utf-8")
        )
        contract_path = self.run / receipt["invocation_contract_artifact"]["path"]
        contract_path.write_text("{}\n", encoding="utf-8")
        self.rebind_submission()

        result = self.validate()

        self.assertFalse(result.ok)
        self.assertTrue(
            any("negative-search invocation contract" in error for error in result.errors),
            result.errors,
        )

    def test_negative_search_rehashed_path_artifact_cannot_shrink_universe(self) -> None:
        receipt_path = self.run / "evidence" / "ARI-V-0004.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        path_reference = receipt["path_binding"]["artifact"]
        path_artifact = self.run / path_reference["path"]
        path_document = json.loads(path_artifact.read_text(encoding="utf-8"))
        path_document["searched_paths"] = path_document["searched_paths"][:-1]
        forged_digest = _write(
            path_artifact,
            ari_validate._canonical_json_bytes(path_document),
        )
        path_reference["sha256"] = forged_digest
        receipt["argv_template"][
            receipt["path_binding"]["argv_sha256_index"]
        ] = forged_digest
        _reseal_negative_search_artifacts(self.run, receipt)
        _write_json(receipt_path, receipt)
        self.rebind_submission()

        result = self.validate()

        self.assertFalse(result.ok)
        self.assertTrue(
            any(
                "negative-search path artifact" in error
                and "does not exactly match" in error
                for error in result.errors
            ),
            result.errors,
        )

    def test_negative_search_structured_result_cannot_disagree_with_receipt(self) -> None:
        receipt_path = self.run / "evidence" / "ARI-V-0004.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        result_path = self.run / receipt["stdout"]["path"]
        result_document = json.loads(result_path.read_text(encoding="utf-8"))
        result_document["search_errors"] = ["permission denied"]
        receipt["stdout"]["sha256"] = _write(
            result_path,
            ari_validate._canonical_json_bytes(result_document),
        )
        _write_json(receipt_path, receipt)
        self.rebind_submission()

        result = self.validate()

        self.assertFalse(result.ok)
        self.assertTrue(
            any(
                "negative-search structured result" in error
                and "does not exactly match" in error
                for error in result.errors
            ),
            result.errors,
        )

    def test_negative_search_pattern_file_is_exact_canonical_custody(self) -> None:
        receipt_path = self.run / "evidence" / "ARI-V-0004.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        _seal_negative_search_contract(self.run, receipt, pattern_artifact=True)
        _write_json(receipt_path, receipt)
        self.rebind_submission()

        result = self.validate()

        self.assertTrue(result.ok, result.errors)

    def test_root_model_requires_exactly_one_canonical_root(self) -> None:
        self.rewrite_scope(
            lambda scope: scope["root_model"].__setitem__("canonical_root_count", "1")
        )
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any("canonical_root_count must be the exact integer 1" in error for error in result.errors),
            result.errors,
        )

    def test_root_model_is_mandatory(self) -> None:
        self.rewrite_scope(lambda scope: scope.pop("root_model"))
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any("root_model must be an object" in error for error in result.errors),
            result.errors,
        )

    def test_root_model_rejects_duplicate_external_root_ids(self) -> None:
        def duplicate(scope: dict[str, object]) -> None:
            root_model = scope["root_model"]
            assert isinstance(root_model, dict)
            root_model["external_roots"] = [
                {
                    "id": "billing",
                    "locator": "https://billing-a.example.invalid",
                    "representation": "OPAQUE_ATTESTED",
                },
                {
                    "id": "billing",
                    "locator": "https://billing-b.example.invalid",
                    "representation": "OPAQUE_ATTESTED",
                },
            ]

        self.rewrite_scope(duplicate)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any("duplicate represented external root id 'billing'" in error for error in result.errors),
            result.errors,
        )

    def test_opaque_external_root_requires_current_attestation_and_dependent_claim(self) -> None:
        def add_root(scope: dict[str, object]) -> None:
            root_model = scope["root_model"]
            assert isinstance(root_model, dict)
            root_model["external_roots"] = [
                {
                    "id": "billing",
                    "locator": "https://billing.example.invalid",
                    "representation": "OPAQUE_ATTESTED",
                }
            ]

        self.rewrite_scope(add_root)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any("requires a current, locator-bound attestation" in error for error in result.errors),
            result.errors,
        )
        self.assertTrue(
            any("requires at least one dependent material claim" in error for error in result.errors),
            result.errors,
        )

    def test_current_opaque_external_root_forces_explicit_qualified_canon(self) -> None:
        self.install_opaque_external_root()
        self.rebind_submission()
        result = self.validate()
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.status, "CURRENT_QUALIFIED")
        self.assertTrue(
            any("remains opaque and attestation-dependent" in item for item in result.coverage["qualifications"])
        )
        self.assertEqual(
            result.coverage["denominators"]["root_model"]["validated_external_roots"], 1
        )

    def test_expired_opaque_external_root_attestation_blocks(self) -> None:
        self.install_opaque_external_root(expires_at="2026-01-02T00:00:00Z")
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any(
                "ARI-V-billing-root" in error and "expired" in error
                for error in result.errors
            ),
            result.errors,
        )

    def test_separately_imaged_external_root_binds_full_inventory_custody(self) -> None:
        self.install_imaged_external_root()
        self.rebind_submission()
        result = self.validate()
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.status, "CURRENT_QUALIFIED")
        self.assertEqual(
            result.coverage["denominators"]["root_model"]["validated_external_roots"], 1
        )
        self.assertEqual(result.coverage["denominators"]["root_model"]["imaged"], 1)
        self.assertTrue(
            any(
                "inventory image as of" in item and "not live/current behavior" in item
                for item in result.coverage["qualifications"]
            ),
            result.coverage["qualifications"],
        )

    def test_separately_imaged_external_root_rejects_stale_capture(self) -> None:
        self.install_imaged_external_root(captured_at="2024-01-01T00:00:00Z")
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any("inventory image capture has expired" in error for error in result.errors),
            result.errors,
        )

    def test_separately_imaged_external_root_rejects_future_capture(self) -> None:
        self.install_imaged_external_root(captured_at="2999-01-01T00:00:00Z")
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any(
                "imported inventory captured_at is in the future" in error
                for error in result.errors
            ),
            result.errors,
        )

    def test_separately_imaged_external_root_requires_capture_timestamp(self) -> None:
        imported = self.install_imaged_external_root()
        document = json.loads(imported.read_text(encoding="utf-8"))
        document.pop("captured_at")
        custody_hash = _write_json(imported, document)

        def update_custody(scope: dict[str, object]) -> None:
            root_model = scope["root_model"]
            assert isinstance(root_model, dict)
            root_model["external_roots"][0]["custody"]["sha256"] = custody_hash

        self.rewrite_scope(update_custody)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any("imported inventory requires captured_at" in error for error in result.errors),
            result.errors,
        )

    def test_separately_imaged_external_root_rejects_malformed_capture_timestamp(self) -> None:
        imported = self.install_imaged_external_root()
        document = json.loads(imported.read_text(encoding="utf-8"))
        document["captured_at"] = "not-a-time"
        custody_hash = _write_json(imported, document)

        def update_custody(scope: dict[str, object]) -> None:
            root_model = scope["root_model"]
            assert isinstance(root_model, dict)
            root_model["external_roots"][0]["custody"]["sha256"] = custody_hash

        self.rewrite_scope(update_custody)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any(
                "imported inventory captured_at must be RFC3339" in error
                for error in result.errors
            ),
            result.errors,
        )

    def test_separately_imaged_external_root_rejects_overlong_capture_receipt(self) -> None:
        self.install_imaged_external_root(receipt_ttl_seconds=31_536_001)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any(
                "ttl_seconds exceeds frozen external_receipt_seconds maximum" in error
                for error in result.errors
            ),
            result.errors,
        )

    def test_separately_imaged_external_root_rejects_timestamp_laundering(self) -> None:
        imported = self.install_imaged_external_root()
        document = json.loads(imported.read_text(encoding="utf-8"))
        original_inventory_id = document["inventory_id"]
        document["captured_at"] = "2026-01-02T00:00:00Z"
        custody_hash = _write_json(imported, document)

        def update_custody(scope: dict[str, object]) -> None:
            root_model = scope["root_model"]
            assert isinstance(root_model, dict)
            root_model["external_roots"][0]["custody"]["sha256"] = custody_hash

        self.rewrite_scope(update_custody)
        self.assertEqual(
            ari_validate._inventory_identity_pair(document)[0], original_inventory_id
        )
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any(
                "captured_at does not exactly bind the imported inventory capture" in error
                for error in result.errors
            ),
            result.errors,
        )

    def test_separately_imaged_external_root_requires_dependent_claim(self) -> None:
        self.install_imaged_external_root()
        claims = _read_jsonl(self.run / "claims.jsonl")
        claims[0].pop("external_root_ids")
        claims[0].pop("external_root_as_of")
        _write_jsonl(self.run / "claims.jsonl", claims)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any(
                "requires at least one dependent material inventory-as-of claim" in error
                for error in result.errors
            ),
            result.errors,
        )

    def test_tampered_external_root_image_blocks(self) -> None:
        imported = self.install_imaged_external_root()
        document = json.loads(imported.read_text(encoding="utf-8"))
        document["root"] = str(Path(self.temporary.name) / "redirected-root")
        _write_json(imported, document)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any("artifact sha256 mismatch" in error for error in result.errors),
            result.errors,
        )

    def test_missing_external_root_image_blocks(self) -> None:
        imported = self.install_imaged_external_root()
        imported.unlink()
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any("artifact is missing" in error for error in result.errors),
            result.errors,
        )

    def test_rehashed_external_image_with_forged_ids_still_blocks(self) -> None:
        imported = self.install_imaged_external_root()
        document = json.loads(imported.read_text(encoding="utf-8"))
        document["items"][0]["status"] = "forged"
        forged_hash = _write_json(imported, document)

        def update_record(scope: dict[str, object]) -> None:
            root_model = scope["root_model"]
            assert isinstance(root_model, dict)
            external_roots = root_model["external_roots"]
            assert isinstance(external_roots, list)
            external_roots[0]["custody"]["sha256"] = forged_hash

        self.rewrite_scope(update_record)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any("inventory_id is not derived from its semantic content" in error for error in result.errors),
            result.errors,
        )

    def test_unknown_schema_blocks(self) -> None:
        self.rewrite("run.json", lambda value: value.__setitem__("schema", "ari.run.v2"))
        result = self.validate()
        self.assertEqual(result.status, "BLOCKED")
        self.assertFalse(result.ok)

    def test_source_mutation_is_stale(self) -> None:
        (self.project / "src" / "app.py").write_text("def answer():\n    return 7\n", encoding="utf-8")
        result = self.validate()
        self.assertEqual(result.status, "STALE")
        self.assertTrue(any("stale" in error or "drifted" in error for error in result.errors))

    def test_report_tamper_blocks(self) -> None:
        (self.run / "reports" / "anatomy.md").write_text("tampered\n", encoding="utf-8")
        result = self.validate()
        self.assertEqual(result.status, "BLOCKED")
        self.assertTrue(any("report sha256 mismatch" in error for error in result.errors))

    def test_orphan_inventory_item_is_partial(self) -> None:
        def mutate(value):
            value["ownership"] = {}
            value["sections"][0]["item_ids"] = []

        self.rewrite("sections.json", mutate)
        self.rebind_submission()
        result = self.validate()
        self.assertEqual(result.status, "PARTIAL")
        self.assertEqual(result.coverage["coverage"]["disposition"]["numerator"], 0)

    def test_terminal_disposition_requires_real_basis_and_cannot_feed_material_claim(self) -> None:
        inventory = json.loads((self.run / "inventory.json").read_text(encoding="utf-8"))
        source_id = next(item["id"] for item in inventory["items"] if item["path"] == "src/app.py")

        def mutate(value):
            value["ownership"].pop(source_id)
            value["sections"][0]["item_ids"].remove(source_id)
            value["terminal_dispositions"] = {
                source_id: {
                    "status": "OUT_OF_SCOPE",
                    "reason": "trust me",
                    "policy_id": "NONEXISTENT-POLICY",
                }
            }

        self.rewrite("sections.json", mutate)
        self.replace_coverage_count("Examination", "2/2", "1/1")
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("unknown frozen policy" in error for error in result.errors))
        self.assertTrue(any("terminally dispositioned but source evidence" in error for error in result.errors))

    def test_same_examiner_cannot_close_overlap(self) -> None:
        self.rewrite(
            "sections.json",
            lambda value: value["sections"][0]["passes"][1].__setitem__(
                "examiner_id", "lane-a/examiner-1"
            ),
        )
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertEqual(result.coverage["coverage"]["overlap"]["numerator"], 0)

    def test_closure_overlap_requires_each_lane_to_dispose_every_material_claim(self) -> None:
        sections = json.loads((self.run / "sections.json").read_text(encoding="utf-8"))
        physiology = sections["sections"][0]["passes"][1]
        physiology["claim_dispositions"] = physiology["claim_dispositions"][:-1]
        physiology["claim_disposition_digest"] = ari_validate._claim_disposition_digest(
            physiology["claim_dispositions"]
        )
        self.rewrite_examiner_bytes(
            physiology,
            section_id="ARI-SEC-001",
            profile="canon",
            topology="cross-model-cross-method",
            universe_id=sections["universe_id"],
            inventory_id=sections["inventory_id"],
        )
        _write_json(self.run / "sections.json", sections)
        self.rebind_submission()
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertEqual(result.coverage["coverage"]["overlap"]["numerator"], 0)
        self.assertTrue(any("dispose every section material claim" in error for error in result.errors))

    def test_pass_evidence_must_be_reciprocal_to_its_examiner(self) -> None:
        sections = json.loads((self.run / "sections.json").read_text(encoding="utf-8"))
        physiology = sections["sections"][0]["passes"][1]
        negative = next(
            record
            for record in physiology["claim_dispositions"]
            if record["claim_id"].startswith("ARI-C-SURF-")
        )
        negative["evidence_ids"] = ["ARI-V-0004"]
        physiology["claim_disposition_digest"] = ari_validate._claim_disposition_digest(
            physiology["claim_dispositions"]
        )
        self.rewrite_examiner_bytes(
            physiology,
            section_id="ARI-SEC-001",
            profile="canon",
            topology="cross-model-cross-method",
            universe_id=sections["universe_id"],
            inventory_id=sections["inventory_id"],
        )
        _write_json(self.run / "sections.json", sections)
        self.rebind_submission()
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("not current reciprocal custody by its examiner" in error for error in result.errors))

    def test_pass_disputed_disposition_requires_exact_current_claim_disagreement(self) -> None:
        sections = json.loads((self.run / "sections.json").read_text(encoding="utf-8"))
        physiology = sections["sections"][0]["passes"][1]
        disposition = next(
            record
            for record in physiology["claim_dispositions"]
            if record["claim_id"] == "ARI-C-0001"
        )
        disposition["state"] = "DISPUTED"
        disposition["disagreement_ids"] = ["ARI-D-UNRELATED"]
        physiology["claim_disposition_digest"] = ari_validate._claim_disposition_digest(
            physiology["claim_dispositions"]
        )
        self.rewrite_examiner_bytes(
            physiology,
            section_id="ARI-SEC-001",
            profile="canon",
            topology="cross-model-cross-method",
            universe_id=sections["universe_id"],
            inventory_id=sections["inventory_id"],
        )
        _write_json(self.run / "sections.json", sections)
        self.rebind_submission()

        result = self.validate()

        self.assertFalse(result.ok)
        self.assertTrue(
            any(
                "DISPUTED claim 'ARI-C-0001' lacks current disagreement custody"
                in error
                for error in result.errors
            )
        )

    def test_pass_disputed_evidence_must_be_a_competing_side(self) -> None:
        claims = _read_jsonl(self.run / "claims.jsonl")
        claim = next(record for record in claims if record["id"] == "ARI-C-0001")
        claim["state"] = "DISPUTED"
        claim["disagreement_id"] = "ARI-D-0001"
        _write_jsonl(self.run / "claims.jsonl", claims)
        _write_jsonl(
            self.run / "disagreements.jsonl",
            [
                {
                    "schema": "ari.disagreement.v1",
                    "id": "ARI-D-0001",
                    "kind": "behavioral_conflict",
                    "state": "OPEN",
                    "material": True,
                    "load_bearing": False,
                    "summary": "The independent lanes retain competing evidence.",
                    "competing_claim_ids": ["ARI-C-0001"],
                    # Deliberately binds only the anatomy side. The physiology
                    # pass must not borrow its unrelated receipt as a disputed
                    # conclusion merely because the claim cites both receipts.
                    "competing_evidence_ids": ["ARI-V-0001"],
                    "surface_ids": list(claim["surface_ids"]),
                    "normalized_question": "Which captured behavior is authoritative?",
                    "attempted_resolution_steps": ["compared independent receipts"],
                    "evidence_required": "A deciding orthogonal observation.",
                    "owner_question": "Which behavior is intended?",
                    "consequences": "Behavior remains qualified.",
                }
            ],
        )

        sections = json.loads((self.run / "sections.json").read_text(encoding="utf-8"))
        for surface in sections["canon_surfaces"]:
            if surface["surface_id"] in claim["surface_ids"]:
                surface["state"] = "DISPUTED"
                surface["disagreement_ids"] = ["ARI-D-0001"]
                surface["reason"] = "independent evidence remains in conflict"
        for pass_record in sections["sections"][0]["passes"]:
            disposition = next(
                record
                for record in pass_record["claim_dispositions"]
                if record["claim_id"] == "ARI-C-0001"
            )
            disposition["state"] = "DISPUTED"
            disposition["disagreement_ids"] = ["ARI-D-0001"]
            pass_record["claim_disposition_digest"] = ari_validate._claim_disposition_digest(
                pass_record["claim_dispositions"]
            )
            self.rewrite_examiner_bytes(
                pass_record,
                section_id="ARI-SEC-001",
                profile="canon",
                topology="cross-model-cross-method",
                universe_id=sections["universe_id"],
                inventory_id=sections["inventory_id"],
            )
        _write_json(self.run / "sections.json", sections)
        canon = self.run / "CANON.draft.md"
        canon.write_text(
            canon.read_text(encoding="utf-8").replace(
                "[ARI-C-0001]", "[ARI-C-0001] [ARI-D-0001]"
            ),
            encoding="utf-8",
        )
        self.rebind_submission()

        result = self.validate()

        self.assertFalse(result.ok)
        self.assertTrue(
            any(
                "DISPUTED claim 'ARI-C-0001' lacks current disagreement custody"
                in error
                for error in result.errors
            ),
            result.errors,
        )

    def test_preanalysis_packets_do_not_contain_postanalysis_claim_conclusions(self) -> None:
        for name in ("anatomy.md", "physiology.md"):
            packet = (self.run / "packets" / name).read_text(encoding="utf-8")
            self.assertNotIn("ARI-CLAIM-IDS", packet)
            self.assertNotIn("ARI-CLAIM-DISPOSITION-DIGEST", packet)
        result = self.validate()
        self.assertTrue(result.ok, result.errors)

    def test_i1_historical_discovery_pass_is_preserved_but_never_counts_as_closure(self) -> None:
        sections = json.loads((self.run / "sections.json").read_text(encoding="utf-8"))
        section = sections["sections"][0]
        units = list(section["item_ids"])
        historical = {
            "id": "ARI-P-HIST-001",
            "lane": "anatomy",
            "closure_pass": False,
            "examiner_id": "lane-history/examiner-0",
            "context_id": "context-history",
            "model_identity": "model-history",
            "method_family": "initial-classification",
            "topology": "cross-model-cross-method",
            "independence": "independent-context",
            "report_path": "reports/history.md",
            "packet_path": "packets/history.md",
            "snapshot_id": "ARI-SNAP-test",
            "unit_ids": units,
            "unit_digest": ari_validate._id_list_digest(units),
            "intensity": "I1",
            "boundary_checked": True,
            "negative_space_checked": True,
            "sealed_at": "2026-01-01T00:00:00Z",
        }
        identity = {
            "run_id": "ARI-R-test",
            "snapshot_id": "ARI-SNAP-test",
            "profile": "canon",
            "topology": "cross-model-cross-method",
            "universe_id": sections["universe_id"],
            "inventory_id": sections["inventory_id"],
            "unit_ids": units,
            "section_id": "ARI-SEC-001",
            "examiner_id": historical["examiner_id"],
            "context_id": historical["context_id"],
            "model_identity": historical["model_identity"],
            "lane": "anatomy",
        }
        historical["report_sha256"] = _write(
            self.run / historical["report_path"],
            _examiner_artifact("report", pass_id=historical["id"], **identity),
        )
        historical["packet_sha256"] = _write(
            self.run / historical["packet_path"],
            _examiner_artifact("packet", pass_id=historical["id"], **identity),
        )
        section["passes"].insert(0, historical)
        _write_json(self.run / "sections.json", sections)
        self.rebind_submission()
        result = self.validate()
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(
            result.coverage["denominators"]["sections"]["canon_grade_passes"], 2
        )

    def test_bare_edge_boolean_does_not_reconcile(self) -> None:
        edge = {
            "schema": "ari.edge.v1",
            "id": "ARI-E-0001",
            "source": "ARI-SEC-001",
            "destination": "EXTERNAL:caller",
            "state": "RECONCILED",
            "both_endpoints_checked": True,
        }
        _write_jsonl(self.run / "edges.jsonl", [edge])
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertEqual(result.coverage["coverage"]["boundary"]["reconciled_numerator"], 0)

    def test_runtime_artifact_tamper_blocks(self) -> None:
        (self.run / "evidence" / "runtime.stdout.txt").write_text("7\n", encoding="utf-8")
        result = self.validate()
        self.assertEqual(result.status, "BLOCKED")
        self.assertTrue(any("artifact sha256 mismatch" in error for error in result.errors))

    def test_load_bearing_disagreement_blocks(self) -> None:
        disagreement = {
            "schema": "ari.disagreement.v1",
            "id": "ARI-D-0001",
            "state": "OPEN",
            "load_bearing": True,
            "summary": "Runtime result is disputed.",
        }
        _write_jsonl(self.run / "disagreements.jsonl", [disagreement])
        with (self.run / "CANON.draft.md").open("a", encoding="utf-8") as handle:
            handle.write("\nThe runtime result remains disputed and load-bearing. [ARI-D-0001]\n")
        result = self.validate()
        self.assertEqual(result.status, "BLOCKED")
        self.assertTrue(any("load-bearing" in error for error in result.errors))

    def test_accepted_qualification_cannot_hide_load_bearing_disagreement(self) -> None:
        disagreement = {
            "schema": "ari.disagreement.v1",
            "id": "ARI-D-0001",
            "state": "ACCEPTED_QUALIFICATION",
            "load_bearing": True,
            "summary": "The runtime contract remains materially disputed.",
            "resolution": "Accepted as a limitation.",
            "surface_ids": [
                ari_validate._canon_surface_id(
                    "Unknowns, disputes, exclusions, and owner questions"
                )
            ],
        }
        _write_jsonl(self.run / "disagreements.jsonl", [disagreement])
        with (self.run / "CANON.draft.md").open("a", encoding="utf-8") as handle:
            handle.write("\nThe material dispute remains accepted. [ARI-D-0001]\n")
        self.rebind_submission()
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("cannot carry a load-bearing" in error for error in result.errors))

    def test_explicit_no_freshness_is_qualified(self) -> None:
        def mutate(value):
            value["freshness"] = {"mode": "none", "qualified": True, "reason": "offline archive"}

        self.rewrite("snapshot.json", mutate)
        self.bind_current_snapshot()
        self.declare_status("CURRENT / QUALIFIED")
        self.replace_coverage_count("Freshness", "1/1", "0/1")
        self.rebind_submission()
        result = self.validate()
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.status, "CURRENT_QUALIFIED")

    def test_no_freshness_without_reason_is_partial(self) -> None:
        self.rewrite("snapshot.json", lambda value: value.__setitem__("freshness", {"mode": "none"}))
        self.bind_current_snapshot()
        result = self.validate()
        self.assertEqual(result.status, "PARTIAL")

    def test_strict_mode_rejects_uncited_material_prose(self) -> None:
        with (self.run / "CANON.draft.md").open("a", encoding="utf-8") as handle:
            handle.write("\nThis additional material assertion has no evidence citation at all.\n")
        self.rebind_submission()
        result = self.validate(strict=True)
        self.assertEqual(result.status, "PARTIAL")
        self.assertGreater(result.coverage["denominators"]["canon_prose"]["material_blocks_without_citations"], 0)

    def test_missing_final_challenge_is_partial(self) -> None:
        self.rewrite("run.json", lambda value: value.__setitem__("challenge_sweeps", []))
        result = self.validate()
        self.assertEqual(result.status, "PARTIAL")
        self.assertFalse(result.coverage["coverage"]["saturation"]["zero_yield"])

    def test_survey_is_never_publishable(self) -> None:
        self.make_survey()
        result = self.validate()
        self.assertEqual(result.status, "DRAFT")
        self.assertFalse(result.ok)
        self.assertEqual(result.errors, ())
        for dimension in ("overlap", "validation", "saturation"):
            coverage = result.coverage["coverage"][dimension]
            self.assertFalse(coverage["required"])
            self.assertFalse(coverage["applicable"])
            self.assertEqual((coverage["numerator"], coverage["denominator"]), (0, 0))

    def test_survey_requires_one_sealed_i1_pass_per_section(self) -> None:
        self.make_survey()
        self.rewrite(
            "sections.json",
            lambda value: value["sections"][0].__setitem__("passes", []),
        )
        result = self.validate()
        self.assertTrue(any("exactly one Survey pass" in error for error in result.errors))
        self.assertTrue(any("one sealed Survey" in error for error in result.errors))

    def test_survey_rejects_verifier_overlap_and_mixed_lanes(self) -> None:
        self.make_survey()

        def add_second_pass(value):
            pass_record = dict(value["sections"][0]["passes"][0])
            pass_record.update(
                {
                    "context_id": "context-physiology",
                    "examiner_id": "lane-b/examiner-2",
                    "id": "ARI-P-0002",
                    "lane": "physiology",
                    "model_identity": "model-b",
                    "packet_path": "packets/physiology.md",
                    "report_path": "reports/physiology.md",
                }
            )
            physiology_report = self.run / "reports" / "physiology.md"
            physiology_packet = self.run / "packets" / "physiology.md"
            pass_record["report_sha256"] = _hash_bytes(physiology_report.read_bytes())
            pass_record["packet_sha256"] = _hash_bytes(physiology_packet.read_bytes())
            value["sections"][0]["passes"].append(pass_record)

        self.rewrite("sections.json", add_second_pass)
        result = self.validate()
        self.assertTrue(any("exactly one Survey pass" in error for error in result.errors))
        self.assertTrue(any("one anatomy-or-physiology lane consistently" in error for error in result.errors))

    def test_survey_requires_draft_status_and_rejects_untouched_scaffold(self) -> None:
        self.make_survey()
        template = (SCRIPTS.parent / "assets" / "CANON.template.md").read_text(encoding="utf-8")
        run = json.loads((self.run / "run.json").read_text(encoding="utf-8"))
        snapshot = json.loads((self.run / "snapshot.json").read_text(encoding="utf-8"))
        draft = (
            template.replace("{{INTENDED_STATUS}}", "CURRENT / CLOSED")
            .replace("{{RUN_ID}}", run["run_id"])
            .replace("{{SNAPSHOT_ID}}", snapshot["snapshot_id"])
            .replace("{{PROFILE}}", "survey")
            .replace("{{TOPOLOGY}}", "solo-single")
            .replace("{{UNIVERSE_ID}}", run["universe_id"])
        )
        (self.run / "CANON.draft.md").write_text(draft, encoding="utf-8")
        result = self.validate()
        self.assertTrue(any("must declare ARI status DRAFT" in error for error in result.errors))
        self.assertTrue(any("untouched scaffold boilerplate" in error for error in result.errors))

    def test_solo_single_is_rejected_outside_survey(self) -> None:
        self.rewrite("run.json", lambda value: value.__setitem__("topology", "solo-single"))
        self.rewrite("scope.json", lambda value: value.__setitem__("topology", "solo-single"))
        self.rewrite("snapshot.json", lambda value: value.__setitem__("topology", "solo-single"))
        self.bind_current_snapshot()
        canon = self.run / "CANON.draft.md"
        canon.write_text(
            canon.read_text(encoding="utf-8").replace(
                "Topology: `cross-model-cross-method`", "Topology: `solo-single`"
            ),
            encoding="utf-8",
        )
        result = self.validate()
        self.assertTrue(any("valid only for the Survey profile" in error for error in result.errors))

    def test_material_claim_requires_section(self) -> None:
        claims = _read_jsonl(self.run / "claims.jsonl")
        claims[0].pop("section_id")
        _write_jsonl(self.run / "claims.jsonl", claims)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("no section_id" in error for error in result.errors))

    def test_full_current_claim_ledger_rejects_dependency_cycles(self) -> None:
        claims = _read_jsonl(self.run / "claims.jsonl")
        first_id = claims[0]["id"]
        second_id = claims[1]["id"]
        claims[0]["depends_on_claims"] = [second_id]
        claims[1]["depends_on_claims"] = [first_id]
        _write_jsonl(self.run / "claims.jsonl", claims)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any("current claim dependency graph contains cycle" in error for error in result.errors),
            result.errors,
        )

    def test_material_tentative_without_evidence_is_not_publishable(self) -> None:
        claims = _read_jsonl(self.run / "claims.jsonl")
        claim = claims[0]
        claim.update({"state": "TENTATIVE", "evidence_ids": [], "limitations": ["inference only"]})
        _write_jsonl(self.run / "claims.jsonl", claims)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertEqual(
            result.coverage["coverage"]["evidence"]["numerator"],
            len(_NEGATIVE_HEADINGS),
        )

    def test_unknown_edge_endpoints_block(self) -> None:
        edge = json.loads((self.run / "edges.jsonl").read_text(encoding="utf-8"))
        edge["source"] = "ARI-SEC-invented"
        edge["destination"] = "ARI-U-invented"
        _write_jsonl(self.run / "edges.jsonl", [edge])
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("unknown source endpoint" in error for error in result.errors))

    def test_edge_requires_reciprocal_section_boundary_registration(self) -> None:
        def mutate(value):
            value["sections"][0]["boundary"] = {"inputs": [], "outputs": []}

        self.rewrite("sections.json", mutate)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("not registered" in error for error in result.errors))

    def test_runtime_receipt_cannot_exceed_scope_authorization(self) -> None:
        path = self.run / "evidence" / "ARI-V-0002.json"
        receipt = json.loads(path.read_text(encoding="utf-8"))
        receipt["action_classes"] = ["network"]
        _write_json(path, receipt)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("was not authorized" in error for error in result.errors))

    def test_runtime_receipt_requires_full_execution_custody(self) -> None:
        path = self.run / "evidence" / "ARI-V-0002.json"
        receipt = json.loads(path.read_text(encoding="utf-8"))
        receipt.pop("exit_code")
        receipt.pop("started_at")
        receipt.pop("ended_at")
        _write_json(path, receipt)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("start/end" in error for error in result.errors))

    def test_runtime_receipt_must_bind_subject_authorization_and_evidence_artifacts(self) -> None:
        path = self.run / "evidence" / "ARI-V-0002.json"
        receipt = json.loads(path.read_text(encoding="utf-8"))
        report = self.run / "reports" / "anatomy.md"
        receipt.update(
            {
                "authorization_basis": "fabricated",
                "cleanup_result": None,
                "cwd": "/unrelated/attacker-tree",
                "side_effects": None,
                "subject_identity": "not-the-closing-snapshot",
                "stdout": {
                    "path": "reports/anatomy.md",
                    "sha256": _hash_bytes(report.read_bytes()),
                },
            }
        )
        _write_json(path, receipt)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("cwd is outside" in error for error in result.errors))
        self.assertTrue(any("subject_identity object" in error for error in result.errors))
        self.assertTrue(any("side_effects" in error for error in result.errors))
        self.assertTrue(any("cleanup_result" in error for error in result.errors))
        self.assertTrue(any("authorization_basis does not resolve" in error for error in result.errors))
        self.assertTrue(any("execution artifact is outside evidence" in error for error in result.errors))

    def test_new_project_file_is_stale_even_if_snapshot_paths_are_unchanged(self) -> None:
        (self.project / "src" / "new.py").write_text("NEW = True\n", encoding="utf-8")
        result = self.validate()
        self.assertEqual(result.status, "STALE")
        self.assertTrue(any("newly discovered path" in error for error in result.errors))

    def test_snapshot_run_digest_is_enforced(self) -> None:
        self.rewrite("run.json", lambda value: value.__setitem__("current_snapshot_sha256", "0" * 64))
        result = self.validate()
        self.assertEqual(result.status, "STALE")

    def test_live_git_head_change_is_stale_even_when_tree_bytes_are_identical(self) -> None:
        if shutil.which("git") is None:
            self.skipTest("git is unavailable")
        subprocess.run(["git", "init", "-q", str(self.project)], check=True)
        subprocess.run(
            ["git", "-C", str(self.project), "config", "user.email", "audit@example.test"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(self.project), "config", "user.name", "ARI Audit"],
            check=True,
        )
        subprocess.run(["git", "-C", str(self.project), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.project), "commit", "-qm", "opening"], check=True)
        opening_head = subprocess.check_output(
            ["git", "-C", str(self.project), "rev-parse", "HEAD"], text=True
        ).strip()
        inventory = ari_inventory.scan_inventory(
            self.project,
            classify_vcs=False,
            captured_at="2026-01-01T00:00:00Z",
        )
        self.rebind_inventory(inventory, git_head=opening_head)

        subprocess.run(
            ["git", "-C", str(self.project), "commit", "--allow-empty", "-qm", "ref-only drift"],
            check=True,
        )
        closing_head = subprocess.check_output(
            ["git", "-C", str(self.project), "rev-parse", "HEAD"], text=True
        ).strip()
        self.assertNotEqual(opening_head, closing_head)
        result = self.validate()
        self.assertEqual(result.status, "STALE")
        self.assertTrue(any("git head changed" in error.lower() for error in result.errors))

    def test_canon_profile_rejects_inline_evidence(self) -> None:
        claims = _read_jsonl(self.run / "claims.jsonl")
        claim = claims[0]
        claim["state"] = "SUPPORTED"
        claim["evidence_ids"] = []
        claim["evidence"] = [
            {
                "kind": "source",
                "base": "project",
                "path": "src/app.py",
                "sha256": _hash_bytes((self.project / "src" / "app.py").read_bytes()),
            }
        ]
        _write_jsonl(self.run / "claims.jsonl", claims)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("inline evidence" in error for error in result.errors))

    def test_nonmaterial_claim_cannot_cite_material_prose(self) -> None:
        claims = _read_jsonl(self.run / "claims.jsonl")
        claim = claims[0]
        claim["material"] = False
        claim["state"] = "TENTATIVE"
        claim["evidence_ids"] = []
        claim["limitations"] = ["nonmaterial annotation"]
        _write_jsonl(self.run / "claims.jsonl", claims)
        result = self.validate(strict=True)
        self.assertFalse(result.ok)
        self.assertTrue(any("no material claim" in error for error in result.errors))

    def test_resolved_disagreement_cannot_support_unknown_claim(self) -> None:
        claims = _read_jsonl(self.run / "claims.jsonl")
        claim = claims[0]
        claim.update({"state": "UNKNOWN", "evidence_ids": [], "disagreement_id": "ARI-D-0001"})
        disagreement = {
            "schema": "ari.disagreement.v1",
            "id": "ARI-D-0001",
            "state": "RESOLVED",
            "resolution": "The question was resolved.",
        }
        _write_jsonl(self.run / "claims.jsonl", claims)
        _write_jsonl(self.run / "disagreements.jsonl", [disagreement])
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("is resolved" in error for error in result.errors))
        self.assertTrue(any("requires superseding claim and evidence" in error for error in result.errors))

    def test_incremental_profile_requires_prior_lock_and_delta(self) -> None:
        def mutate(value):
            value["profile"] = "incremental"
            value["baseline_snapshot_id"] = None

        self.rewrite("run.json", mutate)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("incremental" in error for error in result.errors))

    def test_incremental_rejects_arbitrary_hash_bound_lock_and_diff_bytes(self) -> None:
        baseline_id = "ARI-SNAP-old"
        baseline_dir = self.run / "snapshots" / baseline_id
        baseline_dir.mkdir()
        (baseline_dir / "inventory.json").write_bytes((self.run / "inventory.json").read_bytes())

        scope = json.loads((self.run / "scope.json").read_text(encoding="utf-8"))
        scope["profile"] = "incremental"
        scope_hash = _write_json(self.run / "scope.json", scope)
        snapshot = json.loads((self.run / "snapshot.json").read_text(encoding="utf-8"))
        snapshot.update({"profile": "incremental", "scope_sha256": scope_hash})
        snapshot_hash = _write_json(self.run / "snapshot.json", snapshot)

        arbitrary = self.run / "evidence" / "runtime.stdout.txt"
        arbitrary_hash = _hash_bytes(arbitrary.read_bytes())
        array_fields = {
            field: []
            for field in (
                "added_claim_ids",
                "removed_claim_ids",
                "changed_claim_ids",
                "revived_claim_ids",
                "stale_claim_ids",
                "disputed_claim_ids",
                "invalidated_claim_ids",
                "invalidated_section_ids",
                "invalidated_edge_ids",
                "retained_claim_ids",
            )
        }
        array_fields.update(
            {
                "dependency_invalidation_complete": True,
                "inventory_diff": {
                    "path": "evidence/runtime.stdout.txt",
                    "sha256": arbitrary_hash,
                },
                "retention_reasons": {},
                "runtime_ttl_expiry_checked": True,
            }
        )

        def mutate_run(value):
            value.update(
                {
                    "baseline_snapshot_id": baseline_id,
                    "current_snapshot_sha256": snapshot_hash,
                    "profile": "incremental",
                    "scope_sha256": scope_hash,
                }
            )
            value["incremental"] = {
                "prior_canon_lock": {
                    "path": "evidence/runtime.stdout.txt",
                    "sha256": arbitrary_hash,
                    "snapshot_id": baseline_id,
                },
                "delta": array_fields,
            }

        self.rewrite("run.json", mutate_run)
        canon = self.run / "CANON.draft.md"
        canon.write_text(
            canon.read_text(encoding="utf-8").replace("Profile: `canon`", "Profile: `incremental`"),
            encoding="utf-8",
        )
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("prior canon lock" in error and "bound JSON" in error for error in result.errors))
        self.assertTrue(any("inventory diff" in error and "bound JSON" in error for error in result.errors))

    def test_minimal_canon_cannot_publish(self) -> None:
        (self.run / "CANON.draft.md").write_text(
            "# Project Canon\n\nThe answer returns forty-two. [ARI-C-0001]\n", encoding="utf-8"
        )
        result = self.validate(strict=True)
        self.assertFalse(result.ok)
        self.assertLess(
            result.coverage["denominators"]["canon_structure"]["present_surfaces"],
            result.coverage["denominators"]["canon_structure"]["required_surfaces"],
        )

    def test_unknown_evidence_kind_cannot_support_claim(self) -> None:
        path = self.run / "evidence" / "ARI-V-0002.json"
        receipt = json.loads(path.read_text(encoding="utf-8"))
        receipt["kind"] = "invented-proof"
        _write_json(path, receipt)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("unsupported or missing evidence kind" in error for error in result.errors))

    def test_duplicate_source_receipts_do_not_create_method_diversity(self) -> None:
        original = json.loads((self.run / "evidence" / "ARI-V-0001.json").read_text(encoding="utf-8"))
        duplicate = dict(original)
        duplicate.update(
            {
                "id": "ARI-V-0002",
                "examiner_id": "lane-b/examiner-2",
                "independence_key": "invented-independent-label",
            }
        )
        _write_json(self.run / "evidence" / "ARI-V-0002.json", duplicate)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertEqual(
            result.coverage["denominators"]["claims"]["strong_status_claims_with_method_diversity"],
            0,
        )

    def test_uncertain_reconciled_edge_is_qualified_not_closed(self) -> None:
        edge = json.loads((self.run / "edges.jsonl").read_text(encoding="utf-8"))
        edge["applicability"] = "UNCERTAIN"
        _write_jsonl(self.run / "edges.jsonl", [edge])
        self.declare_status("CURRENT / QUALIFIED")
        self.rebind_submission()
        result = self.validate()
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.status, "CURRENT_QUALIFIED")

    def test_hash_bound_but_empty_examiner_report_cannot_close(self) -> None:
        report_hash = _write(self.run / "reports" / "anatomy.md", b"# Self-asserted report\n")
        self.rewrite(
            "sections.json",
            lambda value: value["sections"][0]["passes"][0].__setitem__("report_sha256", report_hash),
        )
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("lacks required sections" in error or "too small" in error for error in result.errors))

    def test_hash_bound_but_empty_examiner_packet_cannot_close(self) -> None:
        packet_hash = _write(self.run / "packets" / "anatomy.md", b"# Self-asserted packet\n")
        self.rewrite(
            "sections.json",
            lambda value: value["sections"][0]["passes"][0].__setitem__("packet_sha256", packet_hash),
        )
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("packet" in error and ("sections" in error or "small" in error) for error in result.errors))

    def test_hash_bound_but_empty_challenge_report_cannot_close(self) -> None:
        report_hash = _write(self.run / "reports" / "challenge.md", b"# Zero discoveries\n")
        self.rewrite(
            "run.json",
            lambda value: value["challenge_sweeps"][0].__setitem__("report_sha256", report_hash),
        )
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("challenge" in error or "report" in error for error in result.errors))

    def test_free_form_challenge_methods_without_receipts_cannot_close(self) -> None:
        def mutate(value):
            challenge = value["challenge_sweeps"][-1]
            challenge.pop("method_evidence_ids")
            challenge["methods"] = ["trust-me-rescan", "trust-me-negative-search"]
            challenge["new_units"] = 0
            challenge["new_edges"] = 0

        self.rewrite("run.json", mutate)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("method_evidence_ids" in error for error in result.errors))
        self.assertEqual(result.coverage["coverage"]["saturation"]["methods"], [])

    def test_free_form_method_labels_cannot_override_receipt_semantics(self) -> None:
        self.rewrite(
            "run.json",
            lambda value: value["challenge_sweeps"][-1].__setitem__(
                "methods", ["filesystem-rescan", "negative-space-search"]
            ),
        )
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any("authored methods" in error and "receipt-derived" in error for error in result.errors)
        )

    def test_authored_zero_yield_cannot_hide_receipt_derived_discovery(self) -> None:
        receipt_path = self.run / "evidence" / "ARI-V-CH-SCAN.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        method = receipt["challenge_method"]
        method["observed_unit_ids"] = sorted(
            [*method["observed_unit_ids"], "ARI-I-fabricated-discovery"]
        )
        method["observed_unit_digest"] = ari_validate._id_list_digest(
            method["observed_unit_ids"]
        )
        _seal_challenge_method_contract(self.run, receipt)
        _write_json(receipt_path, receipt)
        self.rebind_submission()

        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any(
                "receipt-derived discoveries" in error
                or "authored new_units contradicts receipt-derived" in error
                for error in result.errors
            )
        )
        self.assertEqual(result.coverage["coverage"]["saturation"]["denominator"], 1)

    def test_distinct_examiner_labels_need_distinct_contexts(self) -> None:
        self.rewrite(
            "sections.json",
            lambda value: value["sections"][0]["passes"][1].__setitem__("context_id", "context-anatomy"),
        )
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertEqual(result.coverage["coverage"]["overlap"]["numerator"], 0)

    def test_snapshot_topology_binding_is_enforced(self) -> None:
        self.rewrite("snapshot.json", lambda value: value.__setitem__("topology", "solo-repeat"))
        self.bind_current_snapshot()
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("topology does not match" in error for error in result.errors))

    def test_scope_and_inventory_universe_policy_must_match(self) -> None:
        self.rewrite("scope.json", lambda value: value.__setitem__("exclude_globs", ["ignored/**"]))
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("scope exclude_globs" in error for error in result.errors))

    def test_canon_cannot_lie_about_machine_coverage(self) -> None:
        material_claims = 1 + len(_NEGATIVE_HEADINGS)
        self.replace_coverage_count(
            "Evidence", f"{material_claims}/{material_claims}", f"{material_claims - 1}/{material_claims}"
        )
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("reports evidence" in error for error in result.errors))

    def test_explicit_root_cannot_substitute_a_different_subject(self) -> None:
        clone = Path(self.temporary.name) / "clone"
        _write(clone / "src" / "app.py", (self.project / "src" / "app.py").read_bytes())
        result = ari_validate.validate_run(self.run, strict=True, project_root=clone)
        self.assertFalse(result.ok)
        self.assertTrue(any("does not match snapshot-bound root" in error for error in result.errors))

    def test_fenced_copy_of_canon_cannot_satisfy_structure_or_citations(self) -> None:
        path = self.run / "CANON.draft.md"
        original = path.read_text(encoding="utf-8")
        path.write_text(f"```markdown\n{original}```\n", encoding="utf-8")
        result = self.validate(strict=True)
        self.assertFalse(result.ok)
        self.assertEqual(
            result.coverage["denominators"]["canon_structure"]["present_surfaces"], 0
        )

    def test_padded_report_with_empty_required_bodies_cannot_close(self) -> None:
        markers = [
            "<!-- ARI-REPORT-SCHEMA: ari.report.v1 -->",
            "<!-- ARI-PASS-ID: ARI-P-0001 -->",
            "<!-- ARI-SNAPSHOT-ID: ARI-SNAP-test -->",
            "<!-- ARI-SECTION-ID: ARI-SEC-001 -->",
            "<!-- ARI-EXAMINER-ID: lane-a/examiner-1 -->",
            "<!-- ARI-LANE: anatomy -->",
        ]
        padded = "\n".join(
            markers
            + ["# Padded report"]
            + [f"## {heading}" for heading in ari_validate.REPORT_HEADINGS]
            + ["ARI-C-0001", "x" * 700]
        ).encode("utf-8")
        digest = _write(self.run / "reports" / "anatomy.md", padded)
        self.rewrite(
            "sections.json",
            lambda value: value["sections"][0]["passes"][0].__setitem__("report_sha256", digest),
        )
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("vacuous required section" in error for error in result.errors))

    def test_authored_historical_counts_cannot_launder_discoveries(self) -> None:
        def mutate(value):
            value["challenge_sweeps"].insert(
                0,
                {
                    "id": "ARI-CH-0000",
                    "sealed_at": "2026-01-01T00:00:01Z",
                    "new_units": 999,
                    "new_edges": 999,
                    "new_unit_ids": [],
                    "new_edge_ids": [],
                    "discoveries_integrated": 0,
                },
            )

        self.rewrite("run.json", mutate)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any(
                "method_evidence_ids" in error
                or "contradicts receipt-derived" in error
                for error in result.errors
            )
        )
        self.assertEqual(result.coverage["coverage"]["saturation"]["denominator"], 0)

    def test_historical_challenge_binds_then_current_universe_before_discovery(self) -> None:
        run = json.loads((self.run / "run.json").read_text(encoding="utf-8"))
        sections = json.loads((self.run / "sections.json").read_text(encoding="utf-8"))
        final_units = list(sections["sections"][0]["item_ids"])
        discovered = final_units[-1]
        input_units = final_units[:-1]
        historical_method_id = "ARI-V-CH-HIST-SCAN"
        historical = {
            "id": "ARI-CH-0000",
            "examiner_id": "lane-d/examiner-4",
            "context_id": "context-historical-challenge",
            "model_identity": "model-d",
            "topology": "cross-model-cross-method",
            "independence": "independent-context",
            "sealed_at": "2026-01-01T00:00:01Z",
            "snapshot_id": "ARI-SNAP-test",
            "method_evidence_ids": [historical_method_id],
            "methods": ["inventory_rescan"],
            "new_units": 1,
            "new_edges": 0,
            "new_unit_ids": [discovered],
            "new_edge_ids": [],
            "unit_ids": input_units,
            "unit_digest": ari_validate._id_list_digest(input_units),
            "edge_ids": ["ARI-E-0001"],
            "edge_digest": ari_validate._id_list_digest(["ARI-E-0001"]),
            "discoveries_integrated": 1,
            "input_universe_id": "ARI-U-before-challenge",
            "resulting_universe_id": run["universe_id"],
            "input_inventory_id": "ARI-I-before-challenge",
            "resulting_inventory_id": sections["inventory_id"],
            "report_path": "reports/challenge-historical.md",
            "packet_path": "packets/challenge-historical.md",
        }
        for kind, path_field, hash_field in (
            ("report", "report_path", "report_sha256"),
            ("packet", "packet_path", "packet_sha256"),
        ):
            historical[hash_field] = _write(
                self.run / historical[path_field],
                _examiner_artifact(
                    kind,
                    pass_id=historical["id"],
                    run_id="ARI-R-test",
                    snapshot_id="ARI-SNAP-test",
                    profile="canon",
                    topology="cross-model-cross-method",
                    universe_id=historical["input_universe_id"],
                    inventory_id=historical["input_inventory_id"],
                    section_id="ARI-ALL",
                    examiner_id=historical["examiner_id"],
                    context_id=historical["context_id"],
                    model_identity=historical["model_identity"],
                    lane="challenge",
                    unit_ids=input_units,
                    method_evidence_ids=(
                        [historical_method_id] if kind == "report" else None
                    ),
                ),
            )
        historical_output_hash = _write(
            self.run / "evidence" / "historical-inventory-rescan.stdout.txt",
            b"Historical rescan discovered one previously omitted inventory unit.\n",
        )
        historical_receipt = {
            "schema": "ari.evidence.v1",
            "id": historical_method_id,
            "claim_ids": [],
            "challenge_id": historical["id"],
            "snapshot_id": "ARI-SNAP-test",
            "kind": "command",
            "examiner_id": historical["examiner_id"],
            "captured_at": "2026-01-01T00:00:00.500000Z",
            "independence_key": "challenge:historical-inventory-rescan",
            "applicability": "EXACT",
            "conditions": ["then-current pre-challenge universe"],
            "limitations": ["runtime-only registrations require a separate method"],
            "argv": [
                "fixture-inventory-rescan",
                historical["id"],
                historical["input_universe_id"],
                historical["input_inventory_id"],
                ari_validate._id_list_digest(input_units),
                ari_validate._id_list_digest(["ARI-E-0001"]),
            ],
            "cwd": str(self.project),
            "started_at": "2026-01-01T00:00:00Z",
            "ended_at": "2026-01-01T00:00:00.500000Z",
            "exit_code": 0,
            "timeout_seconds": 30,
            "environment": {"locale": "C.UTF-8"},
            "executor_identity": "test/historical-challenge-inventory-runner",
            "subject_identity": {"snapshot_id": "ARI-SNAP-test", "root": str(self.project)},
            "execution_scope": "controlled",
            "side_effects": [],
            "cleanup_result": "not_required",
            "action_classes": ["static_reads"],
            "authorization_basis": "scope.action_policy.static_reads=true",
            "stdout": {
                "path": "evidence/historical-inventory-rescan.stdout.txt",
                "sha256": historical_output_hash,
            },
            "challenge_method": {
                "schema": ari_validate.CHALLENGE_METHOD_SCHEMA,
                "challenge_id": historical["id"],
                "method_kind": "inventory_rescan",
                "examiner_id": historical["examiner_id"],
                "snapshot_id": "ARI-SNAP-test",
                "input_universe_id": historical["input_universe_id"],
                "resulting_universe_id": historical["resulting_universe_id"],
                "input_inventory_id": historical["input_inventory_id"],
                "resulting_inventory_id": historical["resulting_inventory_id"],
                "input_unit_ids": sorted(input_units),
                "input_unit_digest": ari_validate._id_list_digest(input_units),
                "input_edge_ids": ["ARI-E-0001"],
                "input_edge_digest": ari_validate._id_list_digest(["ARI-E-0001"]),
                "observed_unit_ids": sorted(final_units),
                "observed_unit_digest": ari_validate._id_list_digest(final_units),
                "observed_edge_ids": ["ARI-E-0001"],
                "observed_edge_digest": ari_validate._id_list_digest(["ARI-E-0001"]),
                "scan_errors": [],
            },
        }
        _seal_challenge_method_contract(self.run, historical_receipt)
        _write_json(
            self.run / "evidence" / f"{historical_method_id}.json",
            historical_receipt,
        )
        run["challenge_sweeps"].insert(0, historical)
        _write_json(self.run / "run.json", run)
        self.replace_coverage_count("Saturation", "0/0", "1/1")
        self.rebind_submission()
        result = self.validate()
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(
            (result.coverage["coverage"]["saturation"]["numerator"], result.coverage["coverage"]["saturation"]["denominator"]),
            (1, 1),
        )

    def test_reciprocal_ownership_cannot_shrink_examination_denominator(self) -> None:
        sections = json.loads((self.run / "sections.json").read_text(encoding="utf-8"))
        removed = sections["sections"][0]["item_ids"].pop()
        remaining = list(sections["sections"][0]["item_ids"])
        self.assertIn(removed, sections["ownership"])
        for pass_record in sections["sections"][0]["passes"]:
            pass_record["unit_ids"] = remaining
            pass_record["unit_digest"] = ari_validate._id_list_digest(remaining)
            self.rewrite_examiner_bytes(
                pass_record,
                section_id="ARI-SEC-001",
                profile="canon",
                topology="cross-model-cross-method",
                universe_id=sections["universe_id"],
                inventory_id=sections["inventory_id"],
            )
        _write_json(self.run / "sections.json", sections)
        self.replace_coverage_count("Examination", "2/2", "1/1")
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertEqual(result.coverage["coverage"]["examination"]["denominator"], 2)
        self.assertTrue(any("ownership is not reciprocal" in error for error in result.errors))
        self.assertTrue(any("shrink or expand" in error for error in result.errors))

    def test_terminal_policy_id_must_semantically_select_exact_item(self) -> None:
        inventory = json.loads((self.run / "inventory.json").read_text(encoding="utf-8"))
        source_id = next(item["id"] for item in inventory["items"] if item["path"] == "src/app.py")
        scope = json.loads((self.run / "scope.json").read_text(encoding="utf-8"))
        scope["omission_policies"].append(
            {"id": "mismatched-policy", "kind": "exact_path", "selector": "docs/other.md"}
        )
        scope_hash = _write_json(self.run / "scope.json", scope)
        snapshot = json.loads((self.run / "snapshot.json").read_text(encoding="utf-8"))
        snapshot["scope_sha256"] = scope_hash
        snapshot_hash = _write_json(self.run / "snapshot.json", snapshot)

        def mutate_sections(value):
            value["ownership"].pop(source_id)
            value["sections"][0]["item_ids"].remove(source_id)
            value["terminal_dispositions"] = {
                source_id: {
                    "status": "OUT_OF_SCOPE",
                    "reason": "selector does not match this item",
                    "policy_id": "mismatched-policy",
                }
            }

        self.rewrite("sections.json", mutate_sections)
        self.rewrite(
            "run.json",
            lambda value: value.update(
                {"scope_sha256": scope_hash, "current_snapshot_sha256": snapshot_hash}
            ),
        )
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("does not select its exact kind/path" in error for error in result.errors))

    def test_terminal_scope_rule_requires_exact_value_and_item_applicability(self) -> None:
        inventory = json.loads((self.run / "inventory.json").read_text(encoding="utf-8"))
        directory_id = next(item["id"] for item in inventory["items"] if item["path"] == "src")

        def mutate(value):
            value["ownership"].pop(directory_id)
            value["sections"][0]["item_ids"].remove(directory_id)
            value["terminal_dispositions"] = {
                directory_id: {
                    "status": "OUT_OF_SCOPE",
                    "reason": "field existence is not a rule",
                    "scope_rule": "scope.follow_symlinks",
                }
            }

        self.rewrite("sections.json", mutate)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("exact frozen field=value" in error for error in result.errors))

    def test_action_authorization_alone_cannot_prove_terminal_state(self) -> None:
        inventory = json.loads((self.run / "inventory.json").read_text(encoding="utf-8"))
        source_id = next(item["id"] for item in inventory["items"] if item["path"] == "src/app.py")
        scope = json.loads((self.run / "scope.json").read_text(encoding="utf-8"))
        scope["action_policy"]["static_reads"] = False
        scope_hash = _write_json(self.run / "scope.json", scope)
        snapshot = json.loads((self.run / "snapshot.json").read_text(encoding="utf-8"))
        snapshot["scope_sha256"] = scope_hash
        snapshot_hash = _write_json(self.run / "snapshot.json", snapshot)

        def mutate_sections(value):
            value["ownership"].pop(source_id)
            value["sections"][0]["item_ids"].remove(source_id)
            value["terminal_dispositions"] = {
                source_id: {
                    "status": "INACCESSIBLE",
                    "reason": "static reads were not authorized",
                    "authorization_basis": "scope.action_policy.static_reads=false",
                    "required_action_class": "static_reads",
                    "item_path": "src/app.py",
                }
            }

        self.rewrite("sections.json", mutate_sections)
        self.rewrite(
            "run.json",
            lambda value: value.update(
                {"scope_sha256": scope_hash, "current_snapshot_sha256": snapshot_hash}
            ),
        )
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("has no resolved frozen policy/claim/evidence basis" in error for error in result.errors))

    def test_validation_counts_are_derived_not_asserted(self) -> None:
        self.rewrite(
            "run.json",
            lambda value: value["validation_plan"].update(
                {"planned_authorized": 999, "completed_authorized": 999}
            ),
        )
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertEqual(
            (result.coverage["coverage"]["validation"]["numerator"], result.coverage["coverage"]["validation"]["denominator"]),
            (0, 0),
        )
        self.assertTrue(any("counts are derived" in error for error in result.errors))

    def test_unique_scenario_result_with_evidence_custody_drives_counts(self) -> None:
        inventory = json.loads((self.run / "inventory.json").read_text(encoding="utf-8"))
        unit_id = next(item["id"] for item in inventory["items"] if item["path"] == "src/app.py")
        scenario = {
            "id": "ARI-SC-0001",
            "authorized": True,
            "snapshot_id": "ARI-SNAP-test",
            "section_id": "ARI-SEC-001",
            "unit_ids": [unit_id],
            "action_classes": ["build_test"],
            "purpose": "Observe the bounded answer invocation.",
        }
        result_record = {
            "scenario_id": "ARI-SC-0001",
            "state": "PASSED",
            "snapshot_id": "ARI-SNAP-test",
            "evidence_ids": ["ARI-V-0002"],
        }
        receipt_path = self.run / "evidence" / "ARI-V-0002.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        receipt.update(
            {
                "scenario_id": "ARI-SC-0001",
                "section_id": "ARI-SEC-001",
                "unit_ids": [unit_id],
            }
        )
        _write_json(receipt_path, receipt)
        self.rewrite(
            "run.json",
            lambda value: value.__setitem__(
                "validation_plan", {"scenarios": [scenario], "results": [result_record]}
            ),
        )
        self.replace_coverage_count("Validation", "0/0", "1/1")
        self.rebind_submission()
        result = self.validate()
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(
            (result.coverage["coverage"]["validation"]["numerator"], result.coverage["coverage"]["validation"]["denominator"]),
            (1, 1),
        )

    def test_unrelated_execution_receipt_cannot_complete_scenario(self) -> None:
        inventory = json.loads((self.run / "inventory.json").read_text(encoding="utf-8"))
        unit_id = next(item["id"] for item in inventory["items"] if item["path"] == "src/app.py")
        self.rewrite(
            "run.json",
            lambda value: value.__setitem__(
                "validation_plan",
                {
                    "scenarios": [
                        {
                            "id": "ARI-SC-0001",
                            "authorized": True,
                            "snapshot_id": "ARI-SNAP-test",
                            "section_id": "ARI-SEC-001",
                            "unit_ids": [unit_id],
                            "action_classes": ["build_test"],
                            "purpose": "Exercise one exact unit.",
                        }
                    ],
                    "results": [
                        {
                            "scenario_id": "ARI-SC-0001",
                            "state": "completed",
                            "snapshot_id": "ARI-SNAP-test",
                            "evidence_ids": ["ARI-V-0002"],
                        }
                    ],
                },
            ),
        )
        self.replace_coverage_count("Validation", "0/0", "0/1")
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("does not bind its exact scenario_id" in error for error in result.errors))
        self.assertEqual(result.coverage["coverage"]["validation"]["numerator"], 0)

    def test_claim_basis_relabel_cannot_outrun_evidence_kinds(self) -> None:
        claims = _read_jsonl(self.run / "claims.jsonl")
        claim = claims[0]
        claim["basis"] = ["DECLARED", "OBSERVED_CONTROLLED"]
        _write_jsonl(self.run / "claims.jsonl", claims)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("validator-derived evidence basis" in error for error in result.errors))

    def test_attestation_cannot_be_relabelled_as_implementation_proof(self) -> None:
        claims = _read_jsonl(self.run / "claims.jsonl")
        claim = claims[0]
        claim.update(
            {
                "basis": ["EXTERNAL_ATTESTED"],
                "evidence_ids": ["ARI-V-0003"],
                "examiner_ids": ["lane-c/examiner-3"],
                "limitations": ["direct live caller observation was unavailable"],
                "state": "SUPPORTED",
            }
        )
        _write_jsonl(self.run / "claims.jsonl", claims)
        self.rebind_submission()
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("implementation behavior requires direct" in error for error in result.errors))
        self.assertTrue(any("external attestation cannot be the sole basis" in error for error in result.errors))

    def test_runtime_corroboration_cannot_count_static_evidence_as_second_runtime_method(self) -> None:
        claims = _read_jsonl(self.run / "claims.jsonl")
        claims[0]["assertion_class"] = "RUNTIME_BEHAVIOR"
        _write_jsonl(self.run / "claims.jsonl", claims)
        self.rebind_submission()

        result = self.validate()

        self.assertFalse(result.ok)
        self.assertTrue(
            any("uses strong state 'corroborated'" in error for error in result.errors),
            result.errors,
        )

    def test_structure_corroboration_cannot_count_runtime_as_a_second_structure_method(self) -> None:
        claims = _read_jsonl(self.run / "claims.jsonl")
        claims[0]["assertion_class"] = "STRUCTURE"
        _write_jsonl(self.run / "claims.jsonl", claims)
        self.rebind_submission()

        result = self.validate()

        self.assertFalse(result.ok)
        self.assertTrue(
            any("uses strong state 'corroborated'" in error for error in result.errors),
            result.errors,
        )

    def test_claim_applicability_and_constraints_cannot_outrun_evidence(self) -> None:
        receipt_path = self.run / "evidence" / "ARI-V-0001.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        receipt.update(
            {
                "applicability": "CONDITIONAL",
                "conditions": ["feature flag answer_mode=legacy"],
                "limitations": ["alternate configuration not observed"],
            }
        )
        _write_json(receipt_path, receipt)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("applicability EXACT outruns" in error for error in result.errors))
        self.assertTrue(any("conditions omit evidence constraints" in error for error in result.errors))
        self.assertTrue(any("limitations omit evidence limitations" in error for error in result.errors))

    def test_external_reconciled_edge_requires_exact_endpoint_bindings(self) -> None:
        receipt_path = self.run / "evidence" / "ARI-V-0003.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        receipt.pop("endpoint_ids")
        _write_json(receipt_path, receipt)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertEqual(result.coverage["coverage"]["boundary"]["reconciled_numerator"], 0)
        self.assertTrue(any("both exact endpoints" in error for error in result.errors))

    def test_internal_endpoint_label_does_not_replace_derived_custody(self) -> None:
        edge = json.loads((self.run / "edges.jsonl").read_text(encoding="utf-8"))
        edge["destination"] = "ARI-SEC-001"
        _write_jsonl(self.run / "edges.jsonl", [edge])
        self.rewrite(
            "sections.json",
            lambda value: value["sections"][0]["boundary"].__setitem__(
                "inputs", ["ARI-E-0001"]
            ),
        )
        receipt_path = self.run / "evidence" / "ARI-V-0003.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        receipt["endpoint_ids"] = ["ARI-SEC-001"]
        _write_json(receipt_path, receipt)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertEqual(result.coverage["coverage"]["boundary"]["reconciled_numerator"], 0)
        self.assertTrue(any("both exact endpoints" in error for error in result.errors))

    def test_deep_profile_cannot_relabel_canon_two_lane_work_as_deep(self) -> None:
        self.relabel_profile("deep")
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("contrast/negative-space lane for deep" in error for error in result.errors))
        self.assertTrue(any("Deep requires at least one unique completed authorized dynamic scenario" in error for error in result.errors))

    def test_assurance_requires_topology_i3_and_third_independent_lane(self) -> None:
        self.relabel_profile("assurance", topology="cross-model")
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("Assurance requires topology cross-model-cross-method" in error for error in result.errors))
        self.assertTrue(any("downgrades assurance floor I3" in error for error in result.errors))
        self.assertTrue(any("contrast/negative-space lane for assurance" in error for error in result.errors))
        self.assertTrue(any("Assurance I3 is not self-attested" in error for error in result.errors))

    def test_cross_method_topology_requires_distinct_method_families_even_for_canon(self) -> None:
        self.rewrite(
            "sections.json",
            lambda value: [
                pass_record.pop("method_family", None)
                for pass_record in value["sections"][0]["passes"]
            ],
        )
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("requires non-empty distinct method_family" in error for error in result.errors))

    def test_execution_artifact_cannot_also_serve_as_examiner_report(self) -> None:
        shared = (self.run / "reports" / "anatomy.md").read_bytes()
        digest = _write(self.run / "evidence" / "dual-role.md", shared)
        self.rewrite(
            "sections.json",
            lambda value: value["sections"][0]["passes"][0].update(
                {"report_path": "evidence/dual-role.md", "report_sha256": digest}
            ),
        )
        receipt_path = self.run / "evidence" / "ARI-V-0002.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        receipt["stdout"] = {"path": "evidence/dual-role.md", "sha256": digest}
        _write_json(receipt_path, receipt)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("report is outside reports/" in error for error in result.errors))

    def test_symlinked_report_custody_is_rejected_even_when_target_hash_matches(self) -> None:
        report = self.run / "reports" / "anatomy.md"
        target = self.run / "reports" / "anatomy.real.md"
        target.write_bytes(report.read_bytes())
        report.unlink()
        report.symlink_to(target.name)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(any("symlink" in error.lower() for error in result.errors))

    def test_pass_unit_relabel_cannot_reduce_required_lane_coverage(self) -> None:
        sections = json.loads((self.run / "sections.json").read_text(encoding="utf-8"))
        subset = sections["sections"][0]["item_ids"][:1]
        for pass_record in sections["sections"][0]["passes"]:
            pass_record["unit_ids"] = subset
            pass_record["unit_digest"] = ari_validate._id_list_digest(subset)
            self.rewrite_examiner_bytes(
                pass_record,
                section_id="ARI-SEC-001",
                profile="canon",
                topology="cross-model-cross-method",
                universe_id=sections["universe_id"],
                inventory_id=sections["inventory_id"],
            )
        _write_json(self.run / "sections.json", sections)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertEqual(result.coverage["coverage"]["examination"]["numerator"], 0)
        self.assertTrue(any("does not exactly cover assigned units" in error for error in result.errors))

    def test_challenge_artifact_must_bind_full_final_universe(self) -> None:
        run = json.loads((self.run / "run.json").read_text(encoding="utf-8"))
        challenge = run["challenge_sweeps"][-1]
        challenge["unit_ids"] = challenge["unit_ids"][:1]
        challenge["unit_digest"] = ari_validate._id_list_digest(challenge["unit_ids"])
        sections = json.loads((self.run / "sections.json").read_text(encoding="utf-8"))
        self.rewrite_examiner_bytes(
            challenge,
            section_id="ARI-ALL",
            profile="canon",
            topology="cross-model-cross-method",
            universe_id=run["universe_id"],
            inventory_id=sections["inventory_id"],
            lane="challenge",
        )
        _write_json(self.run / "run.json", run)
        result = self.validate()
        self.assertFalse(result.ok)
        self.assertTrue(
            any(
                "full closing unit custody" in error
                or "does not exactly bind the method input" in error
                for error in result.errors
            )
        )

    def test_incremental_partition_cannot_be_empty_against_complete_prior_lock(self) -> None:
        inventory = json.loads((self.run / "inventory.json").read_text(encoding="utf-8"))
        inventory_hash = _hash_bytes((self.run / "inventory.json").read_bytes())
        current_snapshot = json.loads((self.run / "snapshot.json").read_text(encoding="utf-8"))
        baseline_id = "ARI-SNAP-old"
        baseline_snapshot = dict(current_snapshot)
        baseline_snapshot["snapshot_id"] = baseline_id
        baseline_snapshot["inventory"] = dict(current_snapshot["inventory"])
        baseline_snapshot["inventory"]["path"] = f"snapshots/{baseline_id}/inventory.json"
        _write_json(self.run / "snapshots" / baseline_id / "inventory.json", inventory)
        baseline_snapshot_hash = _write_json(
            self.run / "snapshots" / baseline_id / "snapshot.json", baseline_snapshot
        )

        prior_dir = self.run / "prior" / "ledgers"
        prior_run = json.loads((self.run / "run.json").read_text(encoding="utf-8"))
        sources: dict[str, bytes] = {
            name: (self.run / name).read_bytes()
            for name in (
                "scope.json",
                "inventory.json",
                "sections.json",
                "edges.jsonl",
                "claims.jsonl",
                "disagreements.jsonl",
            )
        }
        sources["run.json"] = _bytes(prior_run)
        sources["snapshot.json"] = _bytes(baseline_snapshot)
        prior_ledgers: dict[str, dict[str, str]] = {}
        lock_ledgers: dict[str, str] = {}
        for name, data in sources.items():
            relative = f"prior/ledgers/{name}"
            digest = _write(prior_dir / name, data)
            prior_ledgers[name] = {"path": relative, "sha256": digest}
            lock_ledgers[name] = digest

        placeholder_hash = "0" * 64
        lock = {
            "schema": "ari.canon_lock.v1",
            "run_id": "ARI-R-test",
            "profile": "canon",
            "validation_status": "CURRENT_CLOSED",
            "strict_citations": True,
            "validator": {"version": "1.0.0", "coverage_schema": "ari.coverage.v1"},
            "validated_at": "2026-01-01T00:00:00Z",
            "finalized_at": "2026-01-01T00:00:01Z",
            "draft": {"path": "prior/CANON.draft.md", "sha256": placeholder_hash},
            "canon": {"path": "prior/CANON.md", "sha256": placeholder_hash},
            "coverage": {"path": "prior/coverage.json", "sha256": placeholder_hash},
            "validation": {"path": "prior/validation.json", "sha256": placeholder_hash},
            "evidence_index": {"files": 0, "receipts": 0, "sha256": placeholder_hash},
            "ledgers": lock_ledgers,
            "run": prior_ledgers["run.json"],
            "snapshot": {
                "path": f"snapshots/{baseline_id}/snapshot.json",
                "sha256": baseline_snapshot_hash,
                "id": baseline_id,
            },
            "inventory": {
                "path": f"snapshots/{baseline_id}/inventory.json",
                "sha256": inventory_hash,
                "id": inventory["inventory_id"],
            },
            "universe": {"id": inventory["universe_id"], "revision": "baseline"},
            "topology": "cross-model-cross-method",
            "publication_boundary": {"project_root": str(self.project)},
        }
        lock_hash = _write_json(self.run / "prior" / "canon.lock.json", lock)
        inventory_diff = ari_inventory.diff_inventories(inventory, inventory)
        inventory_diff.update(
            {"from_snapshot_id": baseline_id, "to_snapshot_id": "ARI-SNAP-test"}
        )
        diff_hash = _write_json(self.run / "prior" / "inventory-diff.json", inventory_diff)
        delta = {
            field: []
            for field in (
                "added_claim_ids",
                "removed_claim_ids",
                "changed_claim_ids",
                "revived_claim_ids",
                "stale_claim_ids",
                "disputed_claim_ids",
                "invalidated_claim_ids",
                "invalidated_section_ids",
                "invalidated_edge_ids",
                "retained_claim_ids",
            )
        }
        delta.update(
            {
                "dependency_invalidation_complete": True,
                "inventory_diff": {"path": "prior/inventory-diff.json", "sha256": diff_hash},
                "partition_basis": "empty relabel attack",
                "partition_complete": True,
                "retention_reasons": {},
                "runtime_ttl_expiry_checked": True,
            }
        )
        incremental_run = dict(prior_run)
        incremental_run.update(
            {
                "profile": "incremental",
                "baseline_snapshot_id": baseline_id,
                "incremental": {
                    "baseline_profile": "canon",
                    "prior_run_id": "ARI-R-test",
                    "prior_canon_lock": {
                        "path": "prior/canon.lock.json",
                        "sha256": lock_hash,
                        "snapshot_id": baseline_id,
                    },
                    "prior_ledgers": prior_ledgers,
                    "delta": delta,
                },
            }
        )
        claims = [
            json.loads(line)
            for line in (self.run / "claims.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        recorder = ari_validate._Recorder()
        coverage = ari_validate._incremental_gates(
            self.run, incremental_run, current_snapshot, inventory, claims, recorder
        )
        self.assertTrue(coverage["prior_lock_valid"], recorder.errors)
        self.assertFalse(coverage["delta_complete"])
        self.assertTrue(any("claim partition is not exhaustive/disjoint" in error for error in recorder.errors))


class IncrementalInvalidationTests(unittest.TestCase):
    @staticmethod
    def claim(
        claim_id: str,
        statement: str,
        section_id: str,
        dependencies: list[str] | None = None,
    ) -> dict[str, object]:
        return {
            "schema": "ari.claim.v1",
            "id": claim_id,
            "statement": statement,
            "section_id": section_id,
            "material": True,
            "state": "SUPPORTED",
            "basis": ["STATIC_DIRECT"],
            "applicability": "EXACT",
            "conditions": [],
            "limitations": [],
            "depends_on_claims": dependencies or [],
        }

    @staticmethod
    def sections() -> dict[str, object]:
        return {
            "schema": "ari.sections.v1",
            "ownership": {
                "ARI-U-one": "ARI-SEC-one",
                "ARI-U-two": "ARI-SEC-two",
            },
            "sections": [
                {"id": "ARI-SEC-one", "item_ids": ["ARI-U-one"], "passes": []},
                {"id": "ARI-SEC-two", "item_ids": ["ARI-U-two"], "passes": []},
            ],
        }

    def derive(
        self,
        prior: dict[str, dict[str, object]],
        current: dict[str, dict[str, object]],
        *,
        edges: list[dict[str, object]] | None = None,
        prior_inventory: dict[str, object] | None = None,
        current_inventory: dict[str, object] | None = None,
        inventory_diff: dict[str, object] | None = None,
    ) -> tuple[dict[str, object], ari_validate._Recorder]:
        recorder = ari_validate._Recorder()
        result = ari_validate._derive_incremental_invalidation(
            prior,
            current,
            self.sections(),
            self.sections(),
            edges or [],
            edges or [],
            [],
            [],
            prior_inventory or {"items": []},
            current_inventory or {"items": []},
            inventory_diff
            or {
                "added": [],
                "changed": [],
                "removed": [],
                "scope_changed": False,
                "omissions_changed": False,
                "issue_ids_added": [],
                "issue_ids_resolved": [],
            },
            {},
            recorder,
        )
        return result, recorder

    def test_semantic_seed_propagates_through_reverse_dag_and_edge_claim_refs(self) -> None:
        prior = {
            "ARI-C-one": self.claim("ARI-C-one", "old", "ARI-SEC-one"),
            "ARI-C-two": self.claim(
                "ARI-C-two", "dependent", "ARI-SEC-two", ["ARI-C-one"]
            ),
        }
        current = {
            "ARI-C-one": self.claim("ARI-C-one", "new", "ARI-SEC-one"),
            "ARI-C-two": self.claim(
                "ARI-C-two", "dependent", "ARI-SEC-two", ["ARI-C-one"]
            ),
        }
        edge = {
            "schema": "ari.edge.v1",
            "id": "ARI-E-dependent",
            "source": "ARI-SEC-one",
            "destination": "ARI-SEC-two",
            "producer": {"claim_ids": ["ARI-C-one"]},
            "consumer": {"claim_ids": ["ARI-C-two"]},
        }
        derived, recorder = self.derive(prior, current, edges=[edge])
        self.assertFalse(recorder.errors, recorder.errors)
        self.assertEqual(derived["claim_ids"], ["ARI-C-one", "ARI-C-two"])
        self.assertEqual(derived["section_ids"], ["ARI-SEC-one", "ARI-SEC-two"])
        self.assertEqual(derived["edge_ids"], ["ARI-E-dependent"])

    def test_prior_and_current_claim_dependency_cycles_are_rejected(self) -> None:
        cyclic = {
            "ARI-C-one": self.claim("ARI-C-one", "one", "ARI-SEC-one", ["ARI-C-two"]),
            "ARI-C-two": self.claim("ARI-C-two", "two", "ARI-SEC-two", ["ARI-C-one"]),
        }
        derived, recorder = self.derive(cyclic, cyclic)
        self.assertFalse(derived["graphs_valid"])
        self.assertTrue(
            any("dependency graph contains cycle" in error for error in recorder.errors),
            recorder.errors,
        )

    def test_dependency_cycle_gate_handles_graphs_deeper_than_python_recursion(self) -> None:
        claim_ids = [f"ARI-C-deep-{index:04d}" for index in range(1500)]
        claims = {
            claim_id: self.claim(
                claim_id,
                f"claim {index}",
                "ARI-SEC-one",
                [claim_ids[index - 1]] if index else [],
            )
            for index, claim_id in enumerate(claim_ids)
        }
        recorder = ari_validate._Recorder()
        _reverse, valid = ari_validate._incremental_reverse_claim_graph(
            claims, "current", recorder
        )
        self.assertTrue(valid, recorder.errors)

        claims[claim_ids[0]]["depends_on_claims"] = [claim_ids[-1]]
        recorder = ari_validate._Recorder()
        _reverse, valid = ari_validate._incremental_reverse_claim_graph(
            claims, "current", recorder
        )
        self.assertFalse(valid)
        self.assertTrue(
            any("dependency graph contains cycle" in error for error in recorder.errors),
            recorder.errors,
        )

    def test_added_inventory_unit_seeds_owning_claim_and_unmapped_unit_fails(self) -> None:
        current = {
            "ARI-C-one": self.claim("ARI-C-one", "current", "ARI-SEC-one")
        }
        inventory = {
            "items": [
                {
                    "id": "ARI-U-one",
                    "path": "src/new.py",
                    "kind": "file",
                    "status": "hashed",
                }
            ]
        }
        difference = {
            "added": ["src/new.py"],
            "changed": [],
            "removed": [],
            "scope_changed": False,
            "omissions_changed": False,
            "issue_ids_added": [],
            "issue_ids_resolved": [],
        }
        derived, recorder = self.derive(
            {}, current, current_inventory=inventory, inventory_diff=difference
        )
        self.assertFalse(recorder.errors, recorder.errors)
        self.assertEqual(derived["claim_ids"], ["ARI-C-one"])

        derived, recorder = self.derive(
            {}, {}, current_inventory=inventory, inventory_diff=difference
        )
        self.assertEqual(derived["unmapped_inventory_paths"], ["src/new.py"])
        self.assertTrue(
            any("cannot be mapped to any claim dependency" in error for error in recorder.errors)
        )

    def test_invalidated_retained_claim_needs_current_claim_gate_evidence_and_passes(self) -> None:
        snapshot_id = "ARI-SNAP-current"
        claim = self.claim("ARI-C-one", "current", "ARI-SEC-one")
        claim.update(
            {
                "__gate_valid__": True,
                "snapshot_id": snapshot_id,
                "evidence_ids": ["ARI-V-current"],
            }
        )
        evidence = {
            "ARI-V-current": {
                "id": "ARI-V-current",
                "__valid__": True,
                "snapshot_id": snapshot_id,
                "claim_ids": ["ARI-C-one"],
            }
        }
        passes = [
            {
                "lane": lane,
                "closure_pass": True,
                "intensity": "I2",
                "snapshot_id": snapshot_id,
                "unit_ids": ["ARI-U-one"],
                "sealed_at": "2026-01-01T00:00:00Z",
            }
            for lane in ("anatomy", "physiology")
        ]
        sections = {
            "sections": [
                {
                    "id": "ARI-SEC-one",
                    "item_ids": ["ARI-U-one"],
                    "passes": passes,
                }
            ]
        }
        self.assertTrue(
            ari_validate._incremental_retained_claim_revalidated(
                "ARI-C-one", claim, sections, evidence, snapshot_id, "canon"
            )
        )
        passes[0]["closure_pass"] = False
        self.assertFalse(
            ari_validate._incremental_retained_claim_revalidated(
                "ARI-C-one", claim, sections, evidence, snapshot_id, "canon"
            )
        )
        passes[0]["closure_pass"] = True
        evidence["ARI-V-current"]["__valid__"] = False
        self.assertFalse(
            ari_validate._incremental_retained_claim_revalidated(
                "ARI-C-one", claim, sections, evidence, snapshot_id, "canon"
            )
        )


class InputTreeCustodyTests(unittest.TestCase):
    def test_input_tree_index_detects_concurrent_directory_entry_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            run = Path(temporary).resolve() / "run"
            evidence = run / "evidence"
            evidence.mkdir(parents=True)
            (evidence / "sealed.bin").write_bytes(b"sealed evidence bytes\n")
            real_read = ari_validate.os.read
            mutated = False

            def read_then_add_entry(descriptor: int, size: int) -> bytes:
                nonlocal mutated
                if not mutated:
                    mutated = True
                    (evidence / "concurrent.bin").write_bytes(b"concurrent entry\n")
                return real_read(descriptor, size)

            with mock.patch.object(ari_validate.os, "read", side_effect=read_then_add_entry):
                with self.assertRaisesRegex(ValueError, "directory changed while scanning"):
                    ari_validate.input_tree_index(run)


if __name__ == "__main__":
    unittest.main()
