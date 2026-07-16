#!/usr/bin/env python3
"""Pure deterministic derivations shared by ARI authoring and validation.

This module deliberately performs no filesystem access.  Callers must establish
custody for ``run.json`` and ``scope.json`` before supplying their decoded
objects and the exact hash of the captured ``scope.json`` bytes.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Mapping


AUTHORING_SCAFFOLD_SCHEMA = "ari.authoring-scaffold.v1"

CANON_SURFACE_HEADINGS = (
    "Canon status",
    "Scope, permissions, and limitations",
    "Executive system model",
    "System context and external dependencies",
    "Repository and component atlas",
    "Startup, lifecycle, and execution model",
    "End-to-end control and data flows",
    "Components",
    "Interfaces, APIs, commands, events, and contracts",
    "Data model, persistence, caches, and migrations",
    "Configuration, environment, feature flags, and secrets flow",
    "Identity, authorization, trust, and privilege boundaries",
    "Concurrency, jobs, queues, scheduling, and ordering",
    "Failure modes, retries, recovery, and resilience",
    "Build, development, testing, and code generation",
    "CI, release, deployment, infrastructure, and rollback",
    "Observability and operations",
    "Dependencies, supply chain, licenses, generated and opaque artifacts",
    "Documentation and implementation contradictions",
    "Unknowns, disputes, exclusions, and owner questions",
    "Coverage, overlap, validation, and freshness",
    "Change report",
)
CANON_VALIDATOR_DERIVED_SURFACES = {
    "Canon status",
    "Scope, permissions, and limitations",
    "Coverage, overlap, validation, and freshness",
    "Change report",
}


def identifier(value: Mapping[str, Any], *names: str) -> str | None:
    """Return the first non-empty string field, normalized like the validator."""

    for name in names:
        candidate = value.get(name)
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    return None


def heading_key(value: str) -> str:
    return " ".join(re.findall(r"[a-z0-9]+", value.lower()))


def canon_surface_id(heading: str) -> str:
    return "ARI-SURF-" + heading_key(heading).replace(" ", "-")


CANON_SURFACE_IDS = {
    canon_surface_id(heading): heading for heading in CANON_SURFACE_HEADINGS
}


def scope_surface_summary(scope: Mapping[str, Any]) -> dict[str, Any]:
    """Derive the exact semantic scope summary rendered in the Canon."""

    root_model = scope.get("root_model") if isinstance(scope.get("root_model"), Mapping) else {}
    external_roots_raw = root_model.get("external_roots", [])
    external_roots = sorted(
        (
            {
                "id": identifier(record, "id", "root_id"),
                "representation": identifier(record, "representation", "mode"),
            }
            for record in external_roots_raw
            if isinstance(record, Mapping)
        ),
        key=lambda record: str(record.get("id")),
    )
    action_policy = scope.get("action_policy") if isinstance(scope.get("action_policy"), Mapping) else {}
    omission_policies = scope.get("omission_policies", [])
    omission_ids = sorted(
        policy_id
        for record in omission_policies
        if isinstance(record, Mapping)
        if (policy_id := identifier(record, "id", "policy_id")) is not None
    )
    analysis_policy = scope.get("analysis_policy") if isinstance(scope.get("analysis_policy"), Mapping) else {}
    denied_actions = sorted(key for key, value in action_policy.items() if value is False)
    limitations: list[str] = []
    if scope.get("follow_symlinks") is False:
        limitations.append("symlink targets were not followed")
    if scope.get("exclude_globs"):
        limitations.append("frozen exclusion globs remove named paths from semantic examination")
    if denied_actions:
        limitations.append("denied action classes were not exercised")
    if any(record.get("representation") == "OPAQUE_ATTESTED" for record in external_roots):
        limitations.append("opaque external roots remain attestation-dependent")
    return {
        "canonical_root": identifier(root_model, "canonical_filesystem_root")
        or identifier(scope, "root"),
        "include_paths": scope.get("include_paths", []),
        "exclude_globs": scope.get("exclude_globs", []),
        "omission_policy_ids": omission_ids,
        "authorized_action_classes": sorted(
            key for key, value in action_policy.items() if value is True
        ),
        "denied_action_classes": denied_actions,
        "external_model_sharing_authorized": action_policy.get("external_model_sharing") is True,
        "confidentiality": scope.get("confidentiality", {}),
        "external_roots": external_roots,
        "materiality_policy": analysis_policy.get("materiality"),
        "stop_policy": analysis_policy.get("stop"),
        "limitations": limitations,
    }


def scope_surface_summary_digest(scope: Mapping[str, Any]) -> str:
    payload = json.dumps(
        scope_surface_summary(scope),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def scope_surface_markdown(scope: Mapping[str, Any], scope_sha256: str) -> str:
    """Render the exact Scope chapter body accepted by strict validation."""

    summary = scope_surface_summary(scope)
    labels = (
        ("Scope SHA256", scope_sha256),
        ("Canonical root", summary["canonical_root"]),
        ("Included paths", summary["include_paths"]),
        ("Excluded globs", summary["exclude_globs"]),
        ("Omission policies", summary["omission_policy_ids"]),
        ("Authorized actions", summary["authorized_action_classes"]),
        ("Denied actions", summary["denied_action_classes"]),
        ("External model sharing authorized", summary["external_model_sharing_authorized"]),
        ("Confidentiality boundary", summary["confidentiality"]),
        ("External roots", summary["external_roots"]),
        ("Materiality policy", summary["materiality_policy"]),
        ("Stop policy", summary["stop_policy"]),
        ("Explicit limitations", summary["limitations"]),
    )
    return "\n".join(
        f"- {label}: `{json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)}`"
        for label, value in labels
    )


def is_first_run(run: Mapping[str, Any]) -> bool:
    return (
        (identifier(run, "profile") or "").lower() != "incremental"
        and identifier(run, "baseline_snapshot_id")
        == identifier(run, "current_snapshot_id")
        and not isinstance(run.get("incremental"), Mapping)
    )


def authoring_scaffold(
    run: Mapping[str, Any],
    scope: Mapping[str, Any],
    *,
    scope_file_sha256: str,
    scope_document_sha256: str,
) -> dict[str, Any]:
    """Build a deterministic, non-authoritative scaffold for a frozen run.

    ``AUTHOR_REQUIRED`` is intentionally not a validator disposition.  It
    prevents a scaffold from masquerading as completed semantic work.  Authors
    must replace those records with evidence-backed dispositions before ready.
    """

    scope_heading = "Scope, permissions, and limitations"
    first_run = is_first_run(run)
    surfaces: list[dict[str, Any]] = []
    author_required: list[str] = []
    for heading in CANON_SURFACE_HEADINGS:
        surface_id = canon_surface_id(heading)
        derived = heading in {
            "Canon status",
            scope_heading,
            "Coverage, overlap, validation, and freshness",
        } or (heading == "Change report" and first_run)
        record: dict[str, Any] = {
            "claim_ids": [],
            "disagreement_ids": [],
            "heading": heading,
            "state": "VALIDATOR_DERIVED" if derived else "AUTHOR_REQUIRED",
            "surface_id": surface_id,
        }
        if heading == scope_heading:
            record["scope_sha256"] = scope_file_sha256
            record["scope_summary_sha256"] = scope_surface_summary_digest(scope)
        if not derived:
            author_required.append(surface_id)
        surfaces.append(record)

    exact_bodies: dict[str, str] = {
        scope_heading: scope_surface_markdown(scope, scope_file_sha256)
    }
    if first_run:
        exact_bodies["Change report"] = "No prior canon baseline"

    return {
        "author_required_surface_ids": author_required,
        "canon_surfaces": surfaces,
        "custody": {
            "profile": identifier(run, "profile"),
            "run_id": identifier(run, "run_id", "id"),
            "scope_document_sha256": scope_document_sha256,
            "scope_file_sha256": scope_file_sha256,
            "scope_summary_sha256": scope_surface_summary_digest(scope),
            "snapshot_id": identifier(run, "current_snapshot_id"),
        },
        "exact_canon_bodies": exact_bodies,
        "schema": AUTHORING_SCAFFOLD_SCHEMA,
    }
