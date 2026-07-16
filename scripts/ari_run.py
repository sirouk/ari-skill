#!/usr/bin/env python3
"""Create, derive, ready, refresh, and staleness-check ARI runs.

ARI run state is external to the subject project by default.  A run directory
is mode 0700 and its artifacts are mode 0600.  ``start`` creates the custody
spine consumed by ``ari_validate.py``:

* ``run.json`` (``ari.run.v1``)
* ``scope.json`` (``ari.scope.v1``)
* ``snapshot.json`` (``ari.snapshot.v1``)
* ``inventory.json`` (``ari.inventory.v1``)
* ``sections.json`` (``ari.sections.v1``)
* empty, schema-declared JSONL ledgers and the evidence/packet/report folders
* ``CANON.draft.md`` -- never ``CANON.md``

Each snapshot also lives below ``snapshots/<snapshot_id>/``.  ``ready`` records
the author's explicit handoff to validation only after custody and live
freshness checks pass.  ``refresh`` captures a new immutable snapshot, saves a
versioned inventory diff, and always returns the run to draft because the new
snapshot ID invalidates old artifact bindings.  ``diff`` compares a stored
snapshot to another stored snapshot or to a read-only live scan.

The schemas intentionally expose hashes and paths, never project file content.
Section ownership is represented both as ``sections[].item_ids`` (the validator
contract) and ``sections.json.ownership`` (a direct lookup for coordinators).
"""

from __future__ import annotations

import argparse
import datetime as _datetime
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any, Mapping, Sequence

# Installed payload integrity treats every extra file as local drift. Prevent
# local module imports from creating __pycache__ inside the skill itself.
sys.dont_write_bytecode = True

from ari_inventory import (
    INVENTORY_DIFF_SCHEMA,
    INVENTORY_SCHEMA,
    TOOL_VERSION,
    atomic_write_json,
    canonical_json_bytes,
    diff_inventories,
    scan_inventory,
    sha256_json,
    utc_now,
)
from ari_doctor import ExecutionCustodyError, diagnose, execution_custody
from ari_derived import (
    AUTHORING_SCAFFOLD_SCHEMA,
    authoring_scaffold,
)
from ari_update_check import (
    _DirectoryGuard as _InstallDirectoryGuard,
    _destination_custody as _sealed_install_custody,
    _read_regular_at as _read_install_regular_at,
)


RUN_SCHEMA = "ari.run.v1"
SCOPE_SCHEMA = "ari.scope.v1"
SNAPSHOT_SCHEMA = "ari.snapshot.v1"
SECTIONS_SCHEMA = "ari.sections.v1"
EDGE_SCHEMA = "ari.edge.v1"
CLAIM_SCHEMA = "ari.claim.v1"
DISAGREEMENT_SCHEMA = "ari.disagreement.v1"
EVIDENCE_SCHEMA = "ari.evidence.v1"
UPDATE_RECEIPT_SCHEMA = "ari.update-preflight.v1"
_RUN_ID_RE = re.compile(r"^ARI-R-[A-Za-z0-9][A-Za-z0-9._-]{0,121}$")
_SAFE_RUN_SUFFIX_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,121}$")
_SNAPSHOT_ID_RE = re.compile(r"^ARI-S-[A-Za-z0-9._-]+$")
_PROFILE_CHOICES = ("survey", "canon", "deep", "assurance", "incremental")
_TOPOLOGY_CHOICES = (
    "solo-single",
    "solo-repeat",
    "parallel-same-model",
    "cross-model",
    "cross-model-cross-method",
)
_ACTION_CHOICES = (
    "build_test",
    "containers",
    "credentials",
    "dependency_install",
    "external_model_sharing",
    "live_system",
    "migrations",
    "network",
    "output_replace",
    "repo_scripts",
)
_BASELINE_PROFILE_CHOICES = ("canon", "deep", "assurance")
_UPDATE_STATUS_CHOICES = (
    "unmanaged",
    "not_checked",
    "up_to_date",
    "update_available",
    "local_changed",
    "local_source_dirty",
    "provenance_mismatch",
    "error",
)
_UPDATE_DECISION_CHOICES = (
    "not_applicable",
    "continue_without_update",
    "deferred",
    "auto_updated_reloaded_before_run",
)
_DESCRIPTOR_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_LOCK_SCHEMA = "ari.canon_lock.v1"
_DEFAULT_RUNTIME_TTL_SECONDS = 86_400
_DEFAULT_EXTERNAL_TTL_SECONDS = 604_800
_UPDATE_RECEIPT_MAX_AGE_SECONDS = 3_600
_UPDATE_RECEIPT_FUTURE_SKEW_SECONDS = 300
_MAX_CUSTODY_FILE_BYTES = 256 * 1024 * 1024
_DEFAULT_MATERIALITY_POLICY = (
    "Treat a surface as material when its failure, omission, or misunderstanding can alter "
    "externally observable behavior, trust boundaries, stored data, deployment, operations, "
    "or a decision made from the canon."
)
_DEFAULT_STOP_POLICY = (
    "Stop only at the selected profile's evidence-defined closure gates, an explicit operator "
    "stop, or a recorded safety/authority boundary; a time budget never converts incomplete "
    "work into closure."
)


class RunError(RuntimeError):
    """The requested state transition could not preserve ARI custody."""


def _sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _sha256_document(document: Mapping[str, Any]) -> str:
    return _sha256_bytes(canonical_json_bytes(document))


def _path_is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _default_state_home(project_root: Path) -> Path:
    """Choose a user-private state location outside *project_root*."""

    environment = os.environ.get("ARI_STATE_HOME")
    if environment:
        return Path(environment).expanduser().resolve(strict=False)
    xdg = os.environ.get("XDG_STATE_HOME")
    if xdg:
        candidate = (Path(xdg).expanduser() / "ari").resolve(strict=False)
    else:
        try:
            candidate = (Path.home() / ".local" / "state" / "ari").resolve(strict=False)
        except RuntimeError:
            candidate = Path()
    if str(candidate) and not _path_is_within(candidate, project_root):
        return candidate
    uid = getattr(os, "getuid", lambda: "user")()
    temporary = (Path(tempfile.gettempdir()) / f"ari-{uid}-state").resolve(strict=False)
    if not _path_is_within(temporary, project_root):
        return temporary
    # This only occurs for pathological roots such as '/'.  Keep the path
    # explicit so scope.json can honestly record that state is internally
    # omitted rather than pretending an external location was possible.
    return temporary


def _temporary_state_home() -> Path:
    uid = getattr(os, "getuid", lambda: "user")()
    return (Path(tempfile.gettempdir()) / f"ari-{uid}-state").resolve(strict=False)


def _secure_directory(path: Path, *, create: bool = True) -> Path:
    """Create/check a private directory without accepting a leaf symlink."""

    expanded = path.expanduser()
    if expanded.is_symlink():
        raise RunError(f"refusing symlink as ARI state directory: {expanded}")
    if create:
        expanded.mkdir(mode=0o700, parents=True, exist_ok=True)
    resolved = expanded.resolve(strict=True)
    if not resolved.is_dir():
        raise RunError(f"ARI state path is not a directory: {resolved}")
    metadata = resolved.stat()
    getuid = getattr(os, "getuid", None)
    if getuid is not None and metadata.st_uid != getuid():
        raise RunError(f"ARI state directory is not owned by the current user: {resolved}")
    try:
        os.chmod(resolved, 0o700)
    except OSError as exc:
        raise RunError(f"cannot secure ARI state directory {resolved}: {exc}") from exc
    if resolved.stat().st_mode & 0o077:
        raise RunError(f"ARI state directory is not private (requires mode 0700): {resolved}")
    return resolved


def _atomic_write_bytes(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    temporary = Path(temporary_name)
    try:
        try:
            os.fchmod(descriptor, 0o600)
        except OSError:
            pass
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _load_object(path: Path, expected_schema: str | None = None) -> dict[str, Any]:
    try:
        with path.open("r", encoding="utf-8") as handle:
            value = json.load(handle)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise RunError(f"cannot read {path.name}: {exc}") from exc
    if not isinstance(value, dict):
        raise RunError(f"{path.name} must contain a JSON object")
    if expected_schema is not None and value.get("schema") != expected_schema:
        raise RunError(
            f"{path.name} schema must be {expected_schema!r}, got {value.get('schema')!r}"
        )
    return value


def _project_id(root: Path) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", root.name).strip("-._") or "project"
    digest = hashlib.sha256(str(root).encode("utf-8")).hexdigest()[:12]
    return f"{slug[:48]}-{digest}"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_stable_regular_file(path: Path, label: str) -> bytes:
    """Read one regular file while rejecting symlinks and obvious read races."""

    try:
        before = os.lstat(path)
    except OSError as exc:
        raise RunError(f"cannot inspect {label} {path}: {exc}") from exc
    if stat.S_ISLNK(before.st_mode):
        raise RunError(f"refusing symlink as {label}: {path}")
    if not stat.S_ISREG(before.st_mode):
        raise RunError(f"{label} is not a regular file: {path}")
    if before.st_size > _MAX_CUSTODY_FILE_BYTES:
        raise RunError(
            f"{label} exceeds the {_MAX_CUSTODY_FILE_BYTES}-byte custody import limit: {path}"
        )
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(path, flags)
        opened = os.fstat(descriptor)
        opened_identity = (
            opened.st_dev,
            opened.st_ino,
            opened.st_mode,
            opened.st_size,
            getattr(opened, "st_mtime_ns", int(opened.st_mtime * 1_000_000_000)),
        )
        if not stat.S_ISREG(opened.st_mode) or opened_identity != (
            before.st_dev,
            before.st_ino,
            before.st_mode,
            before.st_size,
            getattr(before, "st_mtime_ns", int(before.st_mtime * 1_000_000_000)),
        ):
            raise RunError(f"{label} changed before it could be opened: {path}")
        chunks: list[bytes] = []
        remaining = _MAX_CUSTODY_FILE_BYTES + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        payload = b"".join(chunks)
        if len(payload) > _MAX_CUSTODY_FILE_BYTES or os.read(descriptor, 1):
            raise RunError(
                f"{label} exceeds the {_MAX_CUSTODY_FILE_BYTES}-byte custody import limit: {path}"
            )
        closed_state = os.fstat(descriptor)
        after = os.lstat(path)
    except RunError:
        raise
    except OSError as exc:
        raise RunError(f"cannot read {label} {path}: {exc}") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)
    identity_before = (
        before.st_dev,
        before.st_ino,
        before.st_mode,
        before.st_size,
        getattr(before, "st_mtime_ns", int(before.st_mtime * 1_000_000_000)),
    )
    identity_after = (
        after.st_dev,
        after.st_ino,
        after.st_mode,
        after.st_size,
        getattr(after, "st_mtime_ns", int(after.st_mtime * 1_000_000_000)),
    )
    identity_open_after = (
        closed_state.st_dev,
        closed_state.st_ino,
        closed_state.st_mode,
        closed_state.st_size,
        getattr(
            closed_state,
            "st_mtime_ns",
            int(closed_state.st_mtime * 1_000_000_000),
        ),
    )
    if (
        identity_before != identity_after
        or identity_before != identity_open_after
        or len(payload) != before.st_size
    ):
        raise RunError(f"{label} changed while it was being captured: {path}")
    return payload


def _json_object_from_bytes(payload: bytes, label: str, schema: str | None = None) -> dict[str, Any]:
    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise RunError(f"{label} contains duplicate JSON key {key!r}")
            value[key] = item
        return value

    try:
        value = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=reject_duplicates,
        )
    except (UnicodeError, json.JSONDecodeError, RunError) as exc:
        raise RunError(f"{label} is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise RunError(f"{label} must contain a JSON object")
    if schema is not None and value.get("schema") != schema:
        raise RunError(f"{label} schema must be {schema!r}, got {value.get('schema')!r}")
    return value


def _bound_path(base: Path, value: Any, label: str) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise RunError(f"{label} has no artifact path")
    candidate = Path(value).expanduser()
    if not candidate.is_absolute():
        candidate = base / candidate
    try:
        return candidate.resolve(strict=True)
    except OSError as exc:
        raise RunError(f"{label} artifact is unavailable: {candidate}: {exc}") from exc


def _required_sha256(value: Any, label: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise RunError(f"{label} has no valid lowercase SHA-256")
    return value


def _rfc3339(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    candidate = value.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        parsed = _datetime.datetime.fromisoformat(candidate)
    except ValueError:
        return False
    return parsed.tzinfo is not None


def _verify_bound_bytes(path: Path, expected: Any, label: str) -> bytes:
    digest = _required_sha256(expected, label)
    payload = _read_stable_regular_file(path, label)
    if _sha256_bytes(payload) != digest:
        raise RunError(f"{label} custody hash mismatch: {path}")
    return payload


def _parse_descriptor_pairs(values: Sequence[str] | None, label: str) -> list[dict[str, str]]:
    records: list[dict[str, str]] = []
    seen: set[str] = set()
    for raw in values or []:
        identifier, separator, descriptor = str(raw).partition("=")
        identifier = identifier.strip()
        descriptor = descriptor.strip()
        if not separator or not _DESCRIPTOR_ID_RE.fullmatch(identifier) or not descriptor:
            raise RunError(f"{label} must use ID=DESCRIPTOR with a safe, non-empty ID: {raw!r}")
        if identifier in seen:
            raise RunError(f"duplicate {label} id: {identifier!r}")
        seen.add(identifier)
        records.append({"descriptor": descriptor, "id": identifier, "source": "operator"})
    return records


def _resolve_intended_output(
    project_root: Path,
    intended_output: os.PathLike[str] | str | None,
    prior: Mapping[str, Any] | None,
) -> Path:
    raw: os.PathLike[str] | str
    if intended_output is not None:
        raw = intended_output
    elif prior is not None and isinstance(prior.get("canon_path"), Path):
        raw = prior["canon_path"]
    else:
        raw = "CANON.md"
    candidate = Path(raw).expanduser()
    was_relative = not candidate.is_absolute()
    if was_relative:
        candidate = project_root / candidate
    candidate = Path(os.path.abspath(os.fspath(candidate)))
    if was_relative and not _path_is_within(candidate, project_root):
        raise RunError(
            "a relative intended output must remain inside the canonical root; "
            "use an absolute physical path for external publication"
        )
    current = Path(candidate.anchor)
    for component in candidate.parts[1:]:
        current = current / component
        try:
            metadata = os.lstat(current)
        except FileNotFoundError:
            break
        except OSError as exc:
            raise RunError(f"cannot inspect intended output ancestry {current}: {exc}") from exc
        if stat.S_ISLNK(metadata.st_mode):
            raise RunError(f"refusing symlink in intended canon output ancestry: {current}")
    output = candidate.resolve(strict=False)
    if output == project_root:
        raise RunError("intended canon output cannot be the canonical project root")
    if output.exists() and not output.is_file():
        raise RunError(f"intended canon output exists but is not a regular file: {output}")
    return output


def _derived_output_exclusion(project_root: Path, output: Path) -> str | None:
    try:
        relative = output.relative_to(project_root)
    except ValueError:
        return None
    text = relative.as_posix()
    if not text or text == ".":
        raise RunError("intended canon output cannot represent the project root")
    return text


def _preflight_external_images(values: Sequence[str] | None) -> list[dict[str, Any]]:
    images: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in values or []:
        identifier, separator, source_raw = str(raw).partition("=")
        identifier = identifier.strip()
        if not separator or not _DESCRIPTOR_ID_RE.fullmatch(identifier) or not source_raw:
            raise RunError(
                f"external root image must use ID=INVENTORY_JSON with a safe ID: {raw!r}"
            )
        if identifier in seen:
            raise RunError(f"duplicate external root id: {identifier!r}")
        seen.add(identifier)
        source = Path(source_raw).expanduser().resolve(strict=True)
        payload = _read_stable_regular_file(source, f"external root image {identifier}")
        document = _json_object_from_bytes(
            payload, f"external root image {identifier}", INVENTORY_SCHEMA
        )
        if not isinstance(document.get("root"), str) or not document.get("root"):
            raise RunError(f"external root image {identifier} has no represented root")
        images.append(
            {
                "bytes": payload,
                "id": identifier,
                "inventory_id": document.get("inventory_id"),
                "represented_root": document["root"],
                "sha256": _sha256_bytes(payload),
                "source": source,
                "universe_id": document.get("universe_id"),
            }
        )
    return images


def _parse_claim_ids(payload: bytes, label: str) -> list[str]:
    identifiers: list[str] = []
    for line_number, raw_line in enumerate(payload.splitlines(), 1):
        if not raw_line.strip():
            continue
        record = _json_object_from_bytes(raw_line, f"{label} line {line_number}")
        if record.get("schema") != CLAIM_SCHEMA:
            raise RunError(f"{label} line {line_number} has the wrong claim schema")
        identifier = record.get("id")
        if not isinstance(identifier, str) or not identifier.strip():
            raise RunError(f"{label} line {line_number} has no claim id")
        identifiers.append(identifier)
    if len(identifiers) != len(set(identifiers)):
        raise RunError(f"{label} contains duplicate claim ids")
    return sorted(identifiers)


def _preflight_prior_custody(
    project_root: Path,
    *,
    prior_run: os.PathLike[str] | str | None,
    prior_lock: os.PathLike[str] | str | None,
    baseline_profile: str | None,
) -> dict[str, Any] | None:
    if prior_run is None and prior_lock is None:
        return None
    if prior_run is not None and prior_lock is not None:
        raise RunError("use exactly one of prior_run and prior_lock")
    if baseline_profile is not None and baseline_profile not in _BASELINE_PROFILE_CHOICES:
        raise RunError(f"unsupported incremental baseline profile {baseline_profile!r}")

    if prior_run is not None:
        source_run = Path(prior_run).expanduser().resolve(strict=True)
        if not source_run.is_dir():
            raise RunError(f"prior run is not a directory: {source_run}")
        lock_path = source_run / "canon.lock.json"
    else:
        lock_path = Path(prior_lock).expanduser().resolve(strict=True)  # type: ignore[arg-type]
        source_run = Path()
    lock_bytes = _read_stable_regular_file(lock_path, "prior canon lock")
    lock = _json_object_from_bytes(lock_bytes, "prior canon lock", _LOCK_SCHEMA)
    if lock.get("validation_status") not in {"CURRENT_CLOSED", "CURRENT_QUALIFIED"}:
        raise RunError("prior canon lock is not publishable current custody")
    if not isinstance(lock.get("strict_citations"), bool):
        raise RunError("prior canon lock has no strict-citation decision")
    for field in ("validated_at", "finalized_at"):
        if not _rfc3339(lock.get(field)):
            raise RunError(f"prior canon lock {field} must be RFC3339")
    if not isinstance(lock.get("topology"), (str, dict)):
        raise RunError("prior canon lock has no topology binding")
    validator = lock.get("validator")
    if (
        not isinstance(validator, Mapping)
        or not isinstance(validator.get("version"), str)
        or not validator.get("version")
        or validator.get("coverage_schema") != "ari.coverage.v1"
    ):
        raise RunError("prior canon lock has no compatible validator custody")
    evidence_index = lock.get("evidence_index")
    if not isinstance(evidence_index, Mapping):
        raise RunError("prior canon lock has no evidence-index custody")
    _required_sha256(evidence_index.get("sha256"), "prior evidence index")
    for field in ("universe", "publication_boundary"):
        if not isinstance(lock.get(field), Mapping) or not lock.get(field):
            raise RunError(f"prior canon lock has no {field} custody")
    source_profile = str(lock.get("profile", "")).lower()
    if source_profile not in {*_BASELINE_PROFILE_CHOICES, "incremental"}:
        raise RunError(
            "incremental baseline lock must be Canon, Deep, Assurance, or an incremental continuation"
        )

    draft_ref = lock.get("draft")
    coverage_ref = lock.get("coverage")
    validation_ref = lock.get("validation")
    run_ref = lock.get("run")
    snapshot_ref = lock.get("snapshot")
    inventory_ref = lock.get("inventory")
    canon_ref = lock.get("canon")
    for label, reference in (
        ("prior draft", draft_ref),
        ("prior coverage", coverage_ref),
        ("prior validation", validation_ref),
        ("prior run", run_ref),
        ("prior snapshot", snapshot_ref),
        ("prior inventory", inventory_ref),
        ("prior canon", canon_ref),
    ):
        if not isinstance(reference, Mapping):
            raise RunError(f"prior canon lock has no {label} artifact reference")

    lock_base = lock_path.parent
    run_path = _bound_path(lock_base, run_ref.get("path"), "prior run")
    if prior_run is not None and run_path.parent != source_run:
        raise RunError("prior run option contradicts the run path bound by its lock")
    source_run = run_path.parent
    run_bytes = _verify_bound_bytes(run_path, run_ref.get("sha256"), "prior run")
    run_document = _json_object_from_bytes(run_bytes, "prior run", RUN_SCHEMA)
    if run_document.get("run_id") != lock.get("run_id"):
        raise RunError("prior run and canon lock disagree on run_id")
    if str(run_document.get("profile", "")).lower() != source_profile:
        raise RunError("prior run and canon lock disagree on profile")
    if source_profile == "incremental":
        prior_incremental = run_document.get("incremental")
        target_profile = (
            str(prior_incremental.get("target_profile", "")).lower()
            if isinstance(prior_incremental, Mapping)
            else ""
        )
    else:
        target_profile = source_profile
    if target_profile not in _BASELINE_PROFILE_CHOICES:
        raise RunError(
            "prior incremental run does not bind a Canon, Deep, or Assurance target profile"
        )
    if baseline_profile is not None and baseline_profile != target_profile:
        raise RunError(
            f"requested baseline profile {baseline_profile!r} contradicts target profile {target_profile!r}"
        )

    snapshot_path = _bound_path(lock_base, snapshot_ref.get("path"), "prior snapshot")
    inventory_path = _bound_path(lock_base, inventory_ref.get("path"), "prior inventory")
    canon_path = _bound_path(lock_base, canon_ref.get("path"), "prior canon")
    draft_path = _bound_path(lock_base, draft_ref.get("path"), "prior draft")
    coverage_path = _bound_path(lock_base, coverage_ref.get("path"), "prior coverage")
    validation_path = _bound_path(lock_base, validation_ref.get("path"), "prior validation")
    snapshot_bytes = _verify_bound_bytes(
        snapshot_path, snapshot_ref.get("sha256"), "prior snapshot"
    )
    inventory_bytes = _verify_bound_bytes(
        inventory_path, inventory_ref.get("sha256"), "prior inventory"
    )
    canon_bytes = _verify_bound_bytes(canon_path, canon_ref.get("sha256"), "prior canon")
    draft_bytes = _verify_bound_bytes(draft_path, draft_ref.get("sha256"), "prior draft")
    coverage_bytes = _verify_bound_bytes(
        coverage_path, coverage_ref.get("sha256"), "prior coverage"
    )
    validation_bytes = _verify_bound_bytes(
        validation_path, validation_ref.get("sha256"), "prior validation"
    )
    if draft_bytes != canon_bytes:
        raise RunError("prior canon bytes do not match the finalized draft custody")
    _json_object_from_bytes(coverage_bytes, "prior coverage", "ari.coverage.v1")
    _json_object_from_bytes(validation_bytes, "prior validation", "ari.validation.v1")
    snapshot = _json_object_from_bytes(snapshot_bytes, "prior snapshot", SNAPSHOT_SCHEMA)
    inventory = _json_object_from_bytes(inventory_bytes, "prior inventory", INVENTORY_SCHEMA)
    snapshot_id = snapshot.get("snapshot_id")
    if not isinstance(snapshot_id, str) or not _SNAPSHOT_ID_RE.fullmatch(snapshot_id):
        raise RunError("prior snapshot has no safe snapshot_id")
    if snapshot_ref.get("id") != snapshot_id:
        raise RunError("prior lock and snapshot disagree on snapshot id")
    if snapshot.get("inventory_id") != inventory.get("inventory_id"):
        raise RunError("prior snapshot and inventory disagree on inventory id")
    if inventory_ref.get("id") != inventory.get("inventory_id"):
        raise RunError("prior lock and inventory disagree on inventory id")
    inventory_binding = snapshot.get("inventory")
    if not isinstance(inventory_binding, Mapping) or inventory_binding.get("sha256") != _sha256_bytes(
        inventory_bytes
    ):
        raise RunError("prior snapshot does not hash-bind the prior inventory bytes")
    for label, represented in (
        ("prior snapshot", snapshot.get("root")),
        ("prior inventory", inventory.get("root")),
    ):
        if not isinstance(represented, str) or Path(represented).expanduser().resolve(
            strict=False
        ) != project_root:
            raise RunError(f"{label} does not represent the requested canonical project root")

    ledger_hashes = lock.get("ledgers")
    if not isinstance(ledger_hashes, Mapping):
        raise RunError("prior canon lock has no ledger hash map")
    required_ledgers = (
        "run.json",
        "scope.json",
        "snapshot.json",
        "inventory.json",
        "sections.json",
        "edges.jsonl",
        "claims.jsonl",
        "disagreements.jsonl",
    )
    ledgers: dict[str, bytes] = {}
    for name in required_ledgers:
        expected = ledger_hashes.get(name)
        source = source_run / name
        ledgers[name] = _verify_bound_bytes(source, expected, f"prior ledger {name}")
    if ledgers["snapshot.json"] != snapshot_bytes or ledgers["inventory.json"] != inventory_bytes:
        raise RunError("prior lock artifact references contradict its ledger custody map")
    claim_ids = _parse_claim_ids(ledgers["claims.jsonl"], "prior claims ledger")
    return {
        "baseline_profile": target_profile,
        "auxiliary": {
            "coverage.json": coverage_bytes,
            "validation.json": validation_bytes,
        },
        "canon_bytes": canon_bytes,
        "canon_path": canon_path,
        "claim_ids": claim_ids,
        "inventory": inventory,
        "inventory_bytes": inventory_bytes,
        "ledgers": ledgers,
        "lock": lock,
        "lock_bytes": lock_bytes,
        "lock_path": lock_path,
        "prior_run_id": lock.get("run_id"),
        "snapshot": snapshot,
        "snapshot_bytes": snapshot_bytes,
        "snapshot_id": snapshot_id,
    }


def _sanitise_install_source(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.startswith(("http://", "https://")):
        try:
            parsed = urllib.parse.urlsplit(raw)
            hostname = parsed.hostname or "unknown-host"
            port_value = parsed.port
        except ValueError:
            return "remote:malformed-source"
        port = f":{port_value}" if port_value is not None else ""
        return urllib.parse.urlunsplit((parsed.scheme, hostname + port, parsed.path, "", ""))
    if raw.startswith("ssh://"):
        try:
            parsed = urllib.parse.urlsplit(raw)
            hostname = parsed.hostname or "unknown-host"
            port_value = parsed.port
        except ValueError:
            return "ssh://malformed-source"
        port = f":{port_value}" if port_value is not None else ""
        return urllib.parse.urlunsplit(("ssh", hostname + port, parsed.path, "", ""))
    scp_like = re.fullmatch(r"(?:[^@/:]+@)?([^:/?#]+):([^?#]+)(?:[?#].*)?", raw)
    if scp_like and ("@" in raw or raw.startswith("git")):
        hostname, source_path = scp_like.groups()
        return f"ssh-scp://{hostname}/{source_path.lstrip('/')}"
    candidate = Path(raw).expanduser()
    if candidate.is_absolute() or "/" in raw or "\\" in raw:
        return f"local:{candidate.name or 'source'}"
    return raw


def _methodology_provenance() -> dict[str, Any]:
    """Capture bounded skill/install provenance without requiring managed install."""

    skill_root = Path(__file__).resolve().parent.parent
    skill_file = skill_root / "SKILL.md"
    manifest_file = skill_root / "payload.manifest.json"
    install_file = skill_root / ".ari-install.json"
    result: dict[str, Any] = {
        "identity": "ari-skill",
        "skill": {
            "path": "SKILL.md",
            "sha256": _sha256_file(skill_file) if skill_file.is_file() else None,
        },
        "payload_manifest": {
            "path": "payload.manifest.json",
            "present": manifest_file.is_file(),
            "sha256": _sha256_file(manifest_file) if manifest_file.is_file() else None,
        },
        "managed_install": False,
    }
    if manifest_file.is_file():
        try:
            integrity = diagnose(skill_root)
        except Exception as exc:
            raise RunError(f"ARI payload integrity check could not run: {exc}") from exc
        errors = integrity.get("errors", [])
        if integrity.get("ok") is not True:
            details = "; ".join(str(value) for value in errors[:3])
            suffix = f": {details}" if details else ""
            raise RunError(f"ARI payload integrity check failed{suffix}")
        manifest_sha256 = _sha256_file(manifest_file)
        if integrity.get("manifest_sha256") != manifest_sha256:
            raise RunError("ARI payload integrity result does not bind the current manifest")
        warnings = integrity.get("warnings", [])
        result["integrity"] = {
            "applicable": True,
            "checked": True,
            "checker": "ari_doctor",
            "files_checked": integrity.get("files_checked"),
            "manifest_sha256": manifest_sha256,
            "status": "PASSED",
            "warning_count": len(warnings) if isinstance(warnings, list) else 0,
        }
    else:
        result["integrity"] = {
            "applicable": False,
            "checked": False,
            "checker": "ari_doctor",
            "manifest_sha256": None,
            "status": "NOT_PRESENT",
        }
    try:
        result["execution_custody"] = execution_custody(skill_root)
    except ExecutionCustodyError as exc:
        raise RunError(f"ARI execution payload custody could not be captured: {exc}") from exc
    if not install_file.is_file():
        return result
    try:
        install = json.loads(install_file.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        result["install_metadata_status"] = "unreadable_or_malformed"
        return result
    if not isinstance(install, Mapping):
        result["install_metadata_status"] = "malformed"
        return result
    source = _sanitise_install_source(install.get("source"))
    selected: dict[str, Any] = {
        "commit": install.get("commit"),
        "dirty": install.get("dirty", install.get("source_dirty")),
        "payload_manifest_sha256": install.get(
            "payload_manifest_sha256", install.get("manifest_sha256")
        ),
        "payload_sha256": install.get("payload_sha256", install.get("payload_hash")),
        "ref": install.get("ref"),
        "source": source,
    }
    # Keep only bounded scalar provenance.  Installer receipts can contain
    # target paths and per-file detail that the run does not need to duplicate.
    result["install"] = {
        key: value
        for key, value in selected.items()
        if value is None or isinstance(value, (str, bool, int, float))
    }
    result["install_metadata_status"] = "captured"
    result["managed_install"] = True
    return result


def _running_skill_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _sanitise_update_ref(value: str) -> str:
    raw = value.strip()
    if len(raw) <= 256 and re.fullmatch(r"[A-Za-z0-9._/-]+", raw):
        return raw
    return "redacted"


def _exact_object_keys(value: Any, expected: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise RunError(f"{label} must be a JSON object")
    actual = set(value)
    if actual != expected:
        raise RunError(
            f"{label} fields differ from the {UPDATE_RECEIPT_SCHEMA} contract; "
            f"missing={sorted(expected - actual)} extra={sorted(actual - expected)}"
        )
    return value


def _optional_receipt_sha256(value: Any, label: str) -> str | None:
    if value is None:
        return None
    return _required_sha256(value, label)


def _receipt_timestamp(value: Any) -> str:
    if not _rfc3339(value):
        raise RunError("update receipt checked_at must be an RFC 3339 timestamp")
    assert isinstance(value, str)
    candidate = value[:-1] + "+00:00" if value.endswith("Z") else value
    checked = _datetime.datetime.fromisoformat(candidate).astimezone(_datetime.timezone.utc)
    now = _datetime.datetime.now(_datetime.timezone.utc)
    age = (now - checked).total_seconds()
    if age < -_UPDATE_RECEIPT_FUTURE_SKEW_SECONDS:
        raise RunError("update receipt checked_at is implausibly far in the future")
    if age > _UPDATE_RECEIPT_MAX_AGE_SECONDS:
        raise RunError(
            "update receipt is stale; rerun the update preflight immediately before start"
        )
    return value


def _current_update_payload_custody(path: Path) -> str:
    try:
        return _sealed_install_custody(path)
    except Exception as exc:
        raise RunError(f"cannot verify current ARI installation custody: {exc}") from exc


def _read_stable_update_receipt(path: Path) -> bytes:
    absolute = Path(os.path.abspath(os.path.expanduser(str(path))))
    guard: _InstallDirectoryGuard | None = None
    try:
        guard = _InstallDirectoryGuard(absolute.parent)
        guard.verify()
        leaf = os.stat(absolute.name, dir_fd=guard.fd, follow_symlinks=False)
        if stat.S_ISLNK(leaf.st_mode):
            raise RunError(f"refusing symlink as update preflight receipt: {path}")
        if not stat.S_ISREG(leaf.st_mode):
            raise RunError(f"update preflight receipt is not a regular file: {path}")
        payload = _read_install_regular_at(
            guard.fd,
            absolute.name,
            "update preflight receipt",
            max_bytes=_MAX_CUSTODY_FILE_BYTES,
        )
        guard.verify()
    except Exception as exc:
        raise RunError(f"cannot safely import update preflight receipt {path}: {exc}") from exc
    finally:
        if guard is not None:
            guard.close()
    if len(payload) > _MAX_CUSTODY_FILE_BYTES:
        raise RunError(
            f"update preflight receipt exceeds the {_MAX_CUSTODY_FILE_BYTES}-byte custody import limit"
        )
    return payload


def _verify_update_receipt(
    receipt_path: os.PathLike[str] | str,
    *,
    subject_root: Path,
    trusted_source: str | None,
    trusted_ref: str | None,
) -> tuple[bytes, dict[str, Any]]:
    """Import and semantically verify one updater-produced preflight receipt."""

    if not isinstance(trusted_source, str) or not trusted_source.strip():
        raise RunError("--update-source is required with --update-receipt")
    if not isinstance(trusted_ref, str) or not trusted_ref.strip():
        raise RunError("--update-ref is required with --update-receipt")
    source = trusted_source.strip()
    ref = trusted_ref.strip()
    path = Path(receipt_path).expanduser()
    if subject_root == Path(subject_root.anchor):
        raise RunError(
            "the canonical project root is the filesystem root, so external update-receipt "
            "custody is impossible; select a narrower subject root"
        )
    try:
        physical_receipt = path.resolve(strict=True)
    except OSError as exc:
        raise RunError(f"cannot inspect update preflight receipt {path}: {exc}") from exc
    if _path_is_within(physical_receipt, subject_root):
        raise RunError(
            "--update-receipt must be physically outside the canonical project root"
        )
    payload = _read_stable_update_receipt(path)
    document = _json_object_from_bytes(payload, "update preflight receipt", UPDATE_RECEIPT_SCHEMA)
    _exact_object_keys(
        document,
        {
            "checked_at",
            "destination",
            "installed",
            "mode",
            "network",
            "result",
            "schema",
            "trusted_request",
        },
        "update preflight receipt",
    )
    checked_at = _receipt_timestamp(document.get("checked_at"))
    mode = document.get("mode")
    if mode not in {"online", "offline"}:
        raise RunError("update receipt mode must be online or offline")

    request = _exact_object_keys(
        document.get("trusted_request"),
        {"ref", "ref_sha256", "source", "source_sha256"},
        "update receipt trusted_request",
    )
    expected_source_sha256 = _sha256_bytes(source.encode("utf-8"))
    expected_ref_sha256 = _sha256_bytes(ref.encode("utf-8"))
    if request.get("source_sha256") != expected_source_sha256:
        raise RunError("update receipt trusted source does not match --update-source")
    if request.get("ref_sha256") != expected_ref_sha256:
        raise RunError("update receipt trusted ref does not match --update-ref")
    if request.get("source") != _sanitise_install_source(source):
        raise RunError("update receipt sanitized trusted source is inconsistent")
    if request.get("ref") != _sanitise_update_ref(ref):
        raise RunError("update receipt sanitized trusted ref is inconsistent")

    destination = _exact_object_keys(
        document.get("destination"),
        {"identity", "path", "target"},
        "update receipt destination",
    )
    raw_destination = destination.get("path")
    if not isinstance(raw_destination, str) or not Path(raw_destination).is_absolute():
        raise RunError("update receipt destination.path must be absolute")
    expected_destination = _running_skill_root()
    try:
        receipt_destination = Path(raw_destination).resolve(strict=True)
    except OSError as exc:
        raise RunError(f"update receipt destination is unavailable: {exc}") from exc
    if receipt_destination != expected_destination:
        raise RunError(
            "update receipt destination is not the physical ARI installation executing this run"
        )
    try:
        current_identity = os.lstat(expected_destination)
    except OSError as exc:
        raise RunError(f"cannot inspect current ARI installation identity: {exc}") from exc
    if not stat.S_ISDIR(current_identity.st_mode) or stat.S_ISLNK(current_identity.st_mode):
        raise RunError("the ARI installation bound by the update receipt is not a physical directory")
    identity = _exact_object_keys(
        destination.get("identity"),
        {"device", "inode", "kind", "mode"},
        "update receipt destination.identity",
    )
    expected_identity = {
        "device": current_identity.st_dev,
        "inode": current_identity.st_ino,
        "kind": "directory",
        "mode": stat.S_IMODE(current_identity.st_mode),
    }
    if identity != expected_identity:
        raise RunError("ARI installation identity changed after the update preflight")
    if not isinstance(destination.get("target"), str) or not destination.get("target"):
        raise RunError("update receipt destination.target must be a non-empty string")

    installed = _exact_object_keys(
        document.get("installed"),
        {
            "commit",
            "metadata_sha256",
            "payload_custody_sha256",
            "payload_files_sha256",
            "payload_manifest_file_sha256",
            "payload_manifest_sha256",
            "state",
        },
        "update receipt installed",
    )
    installed_state = installed.get("state")
    if installed_state not in {"absent", "managed", "unmanaged"}:
        raise RunError("update receipt installed.state is unsupported")
    payload_custody = _required_sha256(
        installed.get("payload_custody_sha256"),
        "update receipt installed payload custody",
    )
    for field in (
        "metadata_sha256",
        "payload_files_sha256",
        "payload_manifest_file_sha256",
        "payload_manifest_sha256",
    ):
        _optional_receipt_sha256(installed.get(field), f"update receipt installed.{field}")
    current_custody = _current_update_payload_custody(expected_destination)
    if current_custody != payload_custody:
        raise RunError("ARI installation payload changed after the update preflight")

    network = _exact_object_keys(
        document.get("network"),
        {"freshness", "used"},
        "update receipt network",
    )
    if not isinstance(network.get("used"), bool):
        raise RunError("update receipt network.used must be boolean")
    freshness = network.get("freshness")
    if freshness not in {
        "local-verified",
        "not-attempted",
        "offline-unverified",
        "remote-verified",
        "unavailable",
    }:
        raise RunError("update receipt network.freshness is unsupported")
    if mode == "offline" and network.get("used") is not False:
        raise RunError("offline update receipt contradicts network.used")
    network_used = network.get("used")
    if freshness == "remote-verified" and (mode != "online" or network_used is not True):
        raise RunError("remote-verified update receipt must bind an online network lookup")
    if freshness == "local-verified" and network_used is not False:
        raise RunError("local-verified update receipt cannot claim network use")
    if freshness == "offline-unverified" and (
        mode != "offline" or network_used is not False
    ):
        raise RunError("offline-unverified receipt has contradictory mode/network state")
    if freshness == "unavailable" and (mode != "online" or network_used is not True):
        raise RunError("unavailable remote freshness must bind an attempted online lookup")
    if freshness == "not-attempted" and network_used is not False:
        raise RunError("not-attempted update receipt cannot claim network use")

    result = _exact_object_keys(
        document.get("result"),
        {"local_integrity_status", "reason", "status", "status_line_sha256"},
        "update receipt result",
    )
    status_value = result.get("status")
    local_integrity = result.get("local_integrity_status")
    reason = result.get("reason")
    if status_value not in _UPDATE_STATUS_CHOICES:
        raise RunError("update receipt result.status is unsupported")
    if local_integrity not in _UPDATE_STATUS_CHOICES:
        raise RunError("update receipt result.local_integrity_status is unsupported")
    if not isinstance(reason, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]{1,63}", reason):
        raise RunError("update receipt result.reason is not a stable reason code")
    _required_sha256(result.get("status_line_sha256"), "update receipt status line")
    allowed_reasons = {
        "error": {
            "INSTALL_METADATA_INVALID",
            "REMOTE_FRESHNESS_UNAVAILABLE",
            "UNRECOGNIZED_STATUS",
        },
        "local_changed": {"LOCAL_PAYLOAD_CHANGED", "TRUSTED_PAYLOAD_MISMATCH"},
        "local_source_dirty": {"LOCAL_SOURCE_DIRTY"},
        "not_checked": {"REMOTE_FRESHNESS_NOT_CHECKED"},
        "provenance_mismatch": {"PROVENANCE_MISMATCH"},
        "unmanaged": {"UNMANAGED"},
        "up_to_date": {"UP_TO_DATE"},
        "update_available": {"UPDATE_AVAILABLE"},
    }
    if reason not in allowed_reasons.get(str(status_value), set()):
        raise RunError("update receipt result status/reason combination is contradictory")
    if (
        mode == "offline"
        and status_value == "up_to_date"
        and freshness != "local-verified"
    ):
        raise RunError("offline remote freshness cannot produce up_to_date status")
    if status_value == "not_checked" and (
        mode != "offline" or freshness != "offline-unverified"
    ):
        raise RunError("not_checked update receipt must bind offline-unverified freshness")
    if status_value == "up_to_date" and freshness not in {
        "local-verified",
        "remote-verified",
    }:
        raise RunError("up_to_date receipt has no verified freshness basis")
    if status_value == "provenance_mismatch" and (
        network.get("used") is not False or freshness != "not-attempted"
    ):
        raise RunError("provenance mismatch receipt must prove remote lookup was skipped")
    if installed_state == "managed" and status_value == "unmanaged":
        raise RunError("managed receipt cannot report unmanaged status")
    if installed_state != "managed" and status_value != "unmanaged":
        raise RunError("non-managed receipt has a contradictory result status")

    if installed_state == "managed":
        metadata_sha256 = _required_sha256(
            installed.get("metadata_sha256"),
            "update receipt installed metadata",
        )
        metadata_bytes = _read_stable_regular_file(
            expected_destination / ".ari-install.json",
            "current ARI install metadata",
        )
        if _sha256_bytes(metadata_bytes) != metadata_sha256:
            raise RunError("ARI install metadata changed after the update preflight")
        metadata = _json_object_from_bytes(metadata_bytes, "current ARI install metadata")
        if metadata.get("schema") != "ari.install.v1" or metadata.get("skill") != "ari":
            raise RunError("current ARI install metadata has an unsupported identity")
        if installed.get("commit") != metadata.get("commit"):
            raise RunError("update receipt installed commit does not match current metadata")
        if installed.get("payload_manifest_sha256") != metadata.get(
            "payload_manifest_sha256"
        ):
            raise RunError("update receipt installed manifest does not match current metadata")
        files = metadata.get("files")
        if not isinstance(files, dict):
            raise RunError("current ARI install metadata files map is malformed")
        files_sha256 = _sha256_bytes(
            json.dumps(
                files,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
        )
        if installed.get("payload_files_sha256") != files_sha256:
            raise RunError("update receipt installed payload file map does not match metadata")
        manifest_file_sha256 = installed.get("payload_manifest_file_sha256")
        if manifest_file_sha256 is not None:
            manifest_bytes = _read_stable_regular_file(
                expected_destination / "payload.manifest.json",
                "current ARI payload manifest",
            )
            if _sha256_bytes(manifest_bytes) != manifest_file_sha256:
                raise RunError("ARI payload manifest changed after the update preflight")
        metadata_source = metadata.get("source")
        metadata_ref = metadata.get("ref")
        if status_value != "provenance_mismatch" and (
            metadata_source != source or metadata_ref != ref
        ):
            raise RunError(
                "verified update result does not bind the trusted source/ref to install metadata"
            )

    receipt_sha256 = _sha256_bytes(payload)
    awareness = {
        "ari_run_checked_for_updates": True,
        "basis": "verified_preflight_receipt",
        "checked_at": checked_at,
        "mode": mode,
        "network_freshness": freshness,
        "network_used": network["used"],
        "receipt": {
            "path": "declared/update-preflight.json",
            "schema": UPDATE_RECEIPT_SCHEMA,
            "sha256": receipt_sha256,
        },
        "receipt_sha256": receipt_sha256,
        "result_reason": reason,
        "status": status_value,
    }
    return payload, awareness


def _new_run_id() -> str:
    timestamp = (
        _datetime.datetime.now(_datetime.timezone.utc)
        .strftime("%Y%m%dT%H%M%S%fZ")
    )
    return f"ARI-R-{timestamp}-{secrets.token_hex(4)}"


def _validate_run_id(value: str) -> str:
    if not value.startswith("ARI-R-") and _SAFE_RUN_SUFFIX_RE.fullmatch(value):
        value = "ARI-R-" + value
    if not _RUN_ID_RE.fullmatch(value) or ".." in value:
        raise RunError(
            "run id must be ARI-R- plus safe characters (letters, digits, dot, underscore, hyphen)"
        )
    return value


def _new_snapshot_id() -> str:
    stamp = _datetime.datetime.now(_datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    return f"ARI-S-{stamp}-{secrets.token_hex(3)}"


def _run_git(root: Path, arguments: Sequence[str], *, timeout: float = 8.0) -> tuple[str, int | None, bytes]:
    environment = os.environ.copy()
    environment.update(
        {
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_TERMINAL_PROMPT": "0",
            "LC_ALL": "C",
        }
    )
    try:
        completed = subprocess.run(
            ["git", "-c", "core.quotepath=false", "-C", str(root), *arguments],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
            env=environment,
        )
    except FileNotFoundError:
        return "git_unavailable", None, b""
    except subprocess.TimeoutExpired:
        return "timeout", None, b""
    except OSError:
        return "error", None, b""
    return "ok", completed.returncode, completed.stdout


def _decode_git_text(payload: bytes) -> str:
    return os.fsdecode(payload).strip()


def _git_bool_diff(root: Path, cached: bool = False) -> bool | None:
    arguments = ["diff"]
    if cached:
        arguments.append("--cached")
    arguments.extend(["--quiet", "--ignore-submodules=none", "--", "."])
    state, returncode, _ = _run_git(root, arguments)
    if state != "ok" or returncode not in {0, 1}:
        return None
    return returncode == 1


def _submodule_metadata(root: Path) -> tuple[str, list[dict[str, Any]]]:
    state, returncode, payload = _run_git(root, ["submodule", "status", "--recursive", "--", "."])
    if state != "ok":
        return state, []
    if returncode != 0:
        return "unavailable", []
    records: list[dict[str, Any]] = []
    marker_states = {
        " ": "initialized_at_recorded_commit",
        "-": "uninitialized",
        "+": "checked_out_at_different_commit",
        "U": "merge_conflict",
    }
    for raw_line in payload.splitlines():
        line = os.fsdecode(raw_line)
        if len(line) < 42:
            continue
        marker = line[0]
        head = line[1:41]
        remainder = line[42:]
        # A trailing parenthesized describe string is informative output, not
        # part of the path.  Paths themselves may contain spaces.
        path = re.sub(r" \([^()]*\)$", "", remainder)
        records.append(
            {
                "head": head if re.fullmatch(r"[0-9a-fA-F]{40}", head) else None,
                "path": path.replace(os.sep, "/"),
                "state": marker_states.get(marker, "unknown"),
            }
        )
    records.sort(key=lambda value: str(value["path"]))
    return "ok", records


def collect_git_metadata(root: Path, inventory: Mapping[str, Any]) -> dict[str, Any]:
    """Capture bounded local VCS state without hooks, network, or file discovery."""

    state, returncode, top_payload = _run_git(root, ["rev-parse", "--show-toplevel"])
    if state != "ok":
        return {
            "dirty": None,
            "status": state,
            "untracked_and_ignored_basis": "filesystem inventory; Git unavailable",
        }
    if returncode != 0:
        return {
            "dirty": None,
            "status": "not_repository",
            "untracked_and_ignored_basis": "filesystem inventory; no repository",
        }

    repository_root = Path(_decode_git_text(top_payload)).resolve(strict=False)
    relation = "scope_root" if repository_root == root else "ancestor_repository"
    head_state, head_returncode, head_payload = _run_git(root, ["rev-parse", "--verify", "HEAD"])
    head = _decode_git_text(head_payload) if head_state == "ok" and head_returncode == 0 else None
    branch_state, branch_returncode, branch_payload = _run_git(
        root, ["symbolic-ref", "--quiet", "--short", "HEAD"]
    )
    branch = (
        _decode_git_text(branch_payload)
        if branch_state == "ok" and branch_returncode == 0
        else None
    )
    worktree_dirty = _git_bool_diff(root, cached=False)
    staged_dirty = _git_bool_diff(root, cached=True)
    vcs_counts = inventory.get("summary", {}).get("vcs_counts", {})
    untracked_count = int(vcs_counts.get("untracked", 0)) if isinstance(vcs_counts, Mapping) else 0
    ignored_count = int(vcs_counts.get("ignored", 0)) if isinstance(vcs_counts, Mapping) else 0
    known_dirty = worktree_dirty is True or staged_dirty is True or untracked_count > 0
    dirty: bool | None
    if known_dirty:
        dirty = True
    elif worktree_dirty is False and staged_dirty is False:
        dirty = False
    else:
        dirty = None
    submodule_status, submodules = _submodule_metadata(root)
    return {
        "branch": branch,
        "detached": head is not None and branch is None,
        "dirty": dirty,
        "head": head,
        "ignored_item_count": ignored_count,
        "repository_relation": relation,
        "staged_dirty": staged_dirty,
        "status": "repository",
        "submodule_scan_status": submodule_status,
        "submodules": submodules,
        "tracked_worktree_dirty": worktree_dirty,
        "untracked_and_ignored_basis": "paths discovered by filesystem inventory, then optionally annotated by local Git",
        "untracked_item_count": untracked_count,
    }


def _snapshot_files(inventory: Mapping[str, Any]) -> list[dict[str, str]]:
    files: list[dict[str, str]] = []
    for item in inventory.get("items", []):
        if not isinstance(item, Mapping):
            continue
        if item.get("kind") != "file" or item.get("status") != "ok":
            continue
        path = item.get("path")
        digest = item.get("sha256")
        if isinstance(path, str) and isinstance(digest, str):
            files.append({"path": path, "sha256": digest})
    files.sort(key=lambda value: value["path"])
    return files


def _build_snapshot(
    *,
    run_id: str,
    root: Path,
    profile: str,
    topology: str,
    scope_sha256: str,
    inventory: Mapping[str, Any],
    snapshot_id: str,
    parent_snapshot_id: str | None,
    inventory_path: str,
    change: Mapping[str, Any] | None,
    collect_vcs: bool,
) -> dict[str, Any]:
    git = (
        collect_git_metadata(root, inventory)
        if collect_vcs
        else {
            "dirty": None,
            "status": "not_requested",
            "untracked_and_ignored_basis": "VCS collection disabled by operator",
        }
    )
    head = git.get("head") if isinstance(git.get("head"), str) else None
    timestamp = str(inventory.get("captured_at") or utc_now())
    change_summary = dict(change.get("summary", {})) if isinstance(change, Mapping) else {
        "added": 0,
        "changed": 0,
        "issues_added": 0,
        "issues_resolved": 0,
        "removed": 0,
    }
    files = _snapshot_files(inventory)
    freshness: dict[str, Any] = {
        "captured_at": timestamp,
        "current_git_head": head,
        "mode": "verify",
    }
    if not files:
        freshness.update(
            {
                "mode": "qualified",
                "qualified": True,
                "reason": "snapshot contains no successfully hashed regular files; use inventory diff for addition detection",
            }
        )
    return {
        "captured_at": timestamp,
        "files": files,
        "freshness": freshness,
        "git": git,
        "git_head": head,
        "inventory": {
            "id": inventory.get("inventory_id"),
            "path": inventory_path,
            "schema": INVENTORY_SCHEMA,
            "sha256": _sha256_document(inventory),
        },
        "inventory_id": inventory.get("inventory_id"),
        "universe_id": inventory.get("universe_id"),
        "parent_snapshot_id": parent_snapshot_id,
        "profile": profile,
        "root": str(root),
        "run_id": run_id,
        "schema": SNAPSHOT_SCHEMA,
        "scope_sha256": scope_sha256,
        "snapshot_id": snapshot_id,
        "staleness": {
            "basis_snapshot_id": parent_snapshot_id,
            "basis_was_stale": bool(change.get("stale")) if isinstance(change, Mapping) else False,
            "change_summary": change_summary,
            "state": "fresh_at_capture",
        },
        "topology": topology,
    }


def _starter_sections(run_id: str, inventory: Mapping[str, Any]) -> dict[str, Any]:
    groups: dict[str, list[str]] = {}
    for item in inventory.get("items", []):
        if not isinstance(item, Mapping):
            continue
        item_id = item.get("id")
        path = item.get("path")
        if not isinstance(item_id, str) or not isinstance(path, str):
            continue
        group = path.split("/", 1)[0] if "/" in path else "@root"
        groups.setdefault(group, []).append(item_id)
    sections: list[dict[str, Any]] = []
    ownership: dict[str, str] = {}
    for group in sorted(groups):
        section_id = "ARI-SEC-" + hashlib.sha256(group.encode("utf-8")).hexdigest()[:16]
        item_ids = sorted(groups[group])
        for item_id in item_ids:
            ownership[item_id] = section_id
        sections.append(
            {
                "boundary": {"inputs": [], "outputs": []},
                "id": section_id,
                "item_ids": item_ids,
                "passes": [],
                "scope_paths": ["."] if group == "@root" else [group],
                "status": "unexamined",
                "title": "Root-level surfaces" if group == "@root" else f"Discovery partition: {group}",
            }
        )
    return {
        "created_at": utc_now(),
        "inventory_id": inventory.get("inventory_id"),
        "issue_dispositions": {},
        "ownership": dict(sorted(ownership.items())),
        "partition_basis": "top_level_filesystem_routing_hint; must be repartitioned by behavioral contract",
        "record_schemas": {
            "claim": CLAIM_SCHEMA,
            "disagreement": DISAGREEMENT_SCHEMA,
            "edge": EDGE_SCHEMA,
            "evidence": EVIDENCE_SCHEMA,
        },
        "run_id": run_id,
        "schema": SECTIONS_SCHEMA,
        "sections": sections,
        "universe_id": inventory.get("universe_id"),
    }


def _draft_bytes(
    *,
    run_id: str,
    snapshot_id: str,
    profile: str,
    topology: str,
    universe_id: str,
    root: Path,
) -> bytes:
    template_path = Path(__file__).resolve().parent.parent / "assets" / "CANON.template.md"
    if template_path.is_file():
        text = template_path.read_text(encoding="utf-8")
    else:
        text = (
            "# Project Canon\n\n"
            "Status: `DRAFT`\n\n"
            "This starter must be reconstructed from the ARI ledgers before finalization.\n"
        )
    replacements = {
        "{{RUN_ID}}": run_id,
        "{{SNAPSHOT_ID}}": snapshot_id,
        "{{PROFILE}}": profile,
        "{{TOPOLOGY}}": topology,
        "{{UNIVERSE_ID}}": universe_id,
        "{{PROJECT_ROOT}}": str(root),
        "{{INTENDED_STATUS}}": "DRAFT",
    }
    for marker, value in replacements.items():
        text = text.replace(marker, value)
    return text.encode("utf-8")


def _run_paths() -> dict[str, str]:
    return {
        "canon_draft": "CANON.draft.md",
        "claims": "claims.jsonl",
        "diffs": "diffs",
        "disagreements": "disagreements.jsonl",
        "edges": "edges.jsonl",
        "evidence": "evidence",
        "inventory": "inventory.json",
        "packets": "packets",
        "questions": "questions.md",
        "reports": "reports",
        "scope": "scope.json",
        "sections": "sections.json",
        "snapshot": "snapshot.json",
        "snapshots": "snapshots",
        "update_preflight": "declared/update-preflight.json",
    }


def _persist_snapshot(run_dir: Path, snapshot: Mapping[str, Any], inventory: Mapping[str, Any]) -> None:
    snapshot_id = str(snapshot["snapshot_id"])
    if not _SNAPSHOT_ID_RE.fullmatch(snapshot_id):
        raise RunError(f"unsafe snapshot id: {snapshot_id!r}")
    destination = _secure_directory(run_dir / "snapshots" / snapshot_id)
    atomic_write_json(destination / "inventory.json", inventory)
    atomic_write_json(destination / "snapshot.json", snapshot)
    atomic_write_json(run_dir / "inventory.json", inventory)
    atomic_write_json(run_dir / "snapshot.json", snapshot)


def _write_read_only(path: Path, payload: bytes) -> None:
    _atomic_write_bytes(path, payload)
    try:
        os.chmod(path, 0o400)
    except OSError as exc:
        raise RunError(f"cannot make imported custody read-only: {path}: {exc}") from exc
    if stat.S_IMODE(path.stat().st_mode) != 0o400:
        raise RunError(f"imported custody did not become read-only: {path}")


def _capture_prior_publication(run_dir: Path, output: Path) -> dict[str, Any]:
    """Copy pre-freeze output bytes as DECLARED navigation, never proof."""

    if not output.exists():
        return {
            "basis": "DECLARED",
            "bytes": None,
            "canonical_support": False,
            "path": None,
            "sha256": None,
            "status": "ABSENT",
        }
    payload = _read_stable_regular_file(output, "prior intended canon output")
    relative = "declared/prior-publication.md"
    destination = run_dir / relative
    _write_read_only(destination, payload)
    return {
        "basis": "DECLARED",
        "bytes": len(payload),
        "canonical_support": False,
        "captured_at": utc_now(),
        "path": relative,
        "sha256": _sha256_bytes(payload),
        "source_path": str(output),
        "status": "CAPTURED_DECLARED_NAVIGATION",
    }


def _import_external_images(run_dir: Path, images: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    represented: list[dict[str, Any]] = []
    for image in images:
        identifier = str(image["id"])
        relative = f"external-roots/{identifier}/inventory.json"
        _write_read_only(run_dir / relative, bytes(image["bytes"]))
        represented.append(
            {
                "custody": {
                    "path": relative,
                    "sha256": image["sha256"],
                },
                "id": identifier,
                "inventory_id": image.get("inventory_id"),
                "locator": str(image["represented_root"]),
                "representation": "SEPARATELY_IMAGED",
                "universe_id": image.get("universe_id"),
            }
        )
    return represented


def _import_incremental_custody(run_dir: Path, prior: Mapping[str, Any]) -> dict[str, Any]:
    baseline_id = str(prior["snapshot_id"])
    baseline_dir = _secure_directory(run_dir / "snapshots" / baseline_id)
    _write_read_only(baseline_dir / "snapshot.json", bytes(prior["snapshot_bytes"]))
    _write_read_only(baseline_dir / "inventory.json", bytes(prior["inventory_bytes"]))

    custody_root = _secure_directory(run_dir / "incremental")
    prior_root = _secure_directory(custody_root / "prior")
    ledgers_root = _secure_directory(prior_root / "ledgers")
    _write_read_only(prior_root / "canon.lock.json", bytes(prior["lock_bytes"]))
    _write_read_only(prior_root / "CANON.md", bytes(prior["canon_bytes"]))
    auxiliary_refs: dict[str, dict[str, str]] = {}
    for name, payload in sorted(prior["auxiliary"].items()):
        relative = f"incremental/prior/{name}"
        _write_read_only(prior_root / name, bytes(payload))
        auxiliary_refs[name] = {"path": relative, "sha256": _sha256_bytes(bytes(payload))}
    ledger_refs: dict[str, dict[str, str]] = {}
    for name, payload in sorted(prior["ledgers"].items()):
        relative = f"incremental/prior/ledgers/{name}"
        _write_read_only(ledgers_root / name, bytes(payload))
        ledger_refs[name] = {"path": relative, "sha256": _sha256_bytes(bytes(payload))}
    return {
        "baseline_profile": prior["baseline_profile"],
        "baseline_snapshot": {
            "path": f"snapshots/{baseline_id}/snapshot.json",
            "sha256": _sha256_bytes(bytes(prior["snapshot_bytes"])),
        },
        "baseline_inventory": {
            "path": f"snapshots/{baseline_id}/inventory.json",
            "sha256": _sha256_bytes(bytes(prior["inventory_bytes"])),
        },
        "prior_canon": {
            "basis": "DECLARED",
            "canonical_support": False,
            "path": "incremental/prior/CANON.md",
            "sha256": _sha256_bytes(bytes(prior["canon_bytes"])),
        },
        "prior_canon_lock": {
            "path": "incremental/prior/canon.lock.json",
            "sha256": _sha256_bytes(bytes(prior["lock_bytes"])),
            "snapshot_id": baseline_id,
        },
        "prior_ledgers": ledger_refs,
        "prior_validation_artifacts": auxiliary_refs,
        "prior_run_id": prior["prior_run_id"],
        "target_profile": prior["baseline_profile"],
    }


def _conservative_incremental_delta(
    claim_ids: Sequence[str], inventory_diff: Mapping[str, str]
) -> dict[str, Any]:
    stale_claim_ids = sorted(set(claim_ids))
    return {
        "added_claim_ids": [],
        "changed_claim_ids": [],
        "dependency_invalidation_complete": False,
        "disputed_claim_ids": [],
        "invalidated_claim_ids": stale_claim_ids,
        "invalidated_edge_ids": [],
        "invalidated_section_ids": [],
        "inventory_diff": dict(inventory_diff),
        "partition_basis": (
            "CONSERVATIVE_ALL_PRIOR_CLAIMS_STALE; move an id only after current-snapshot "
            "re-examination produces the corresponding machine-ledger state"
        ),
        "partition_complete": True,
        "prior_claim_count": len(stale_claim_ids),
        "removed_claim_ids": [],
        "retained_claim_ids": [],
        "retention_reasons": {},
        "revived_claim_ids": [],
        "runtime_ttl_expiry_basis": (
            "all prior claims are stale by construction; no runtime or external receipt "
            "is retained without a new expiry evaluation"
        ),
        "runtime_ttl_expiry_checked": True,
        "stale_claim_ids": stale_claim_ids,
    }


def _incremental_prior_claim_ids(run_dir: Path, incremental: Mapping[str, Any]) -> list[str]:
    ledgers = incremental.get("prior_ledgers")
    reference = ledgers.get("claims.jsonl") if isinstance(ledgers, Mapping) else None
    if not isinstance(reference, Mapping):
        raise RunError("incremental custody has no prior claims ledger reference")
    raw_path = reference.get("path")
    if not isinstance(raw_path, str) or not raw_path:
        raise RunError("incremental prior claims ledger has no path")
    candidate = (run_dir / raw_path).resolve(strict=True)
    if not _path_is_within(candidate, run_dir):
        raise RunError("incremental prior claims ledger escapes run custody")
    payload = _verify_bound_bytes(
        candidate, reference.get("sha256"), "incremental prior claims ledger"
    )
    return _parse_claim_ids(payload, "incremental prior claims ledger")


def start_run(
    root: os.PathLike[str] | str,
    *,
    state_home: os.PathLike[str] | str | None = None,
    run_id: str | None = None,
    profile: str = "canon",
    topology: str | None = None,
    include_paths: Sequence[str] | None = None,
    exclude_globs: Sequence[str] | None = None,
    classify_vcs: bool = True,
    allowed_actions: Sequence[str] | None = None,
    materiality_policy: str | None = None,
    budget_minutes: int | None = None,
    stop_policy: str | None = None,
    intended_output: os.PathLike[str] | str | None = None,
    runtime_ttl_seconds: int = _DEFAULT_RUNTIME_TTL_SECONDS,
    external_ttl_seconds: int = _DEFAULT_EXTERNAL_TTL_SECONDS,
    confidentiality_boundary: str | None = None,
    external_sharing_boundary: str | None = None,
    environment_descriptors: Sequence[str] | None = None,
    tool_descriptors: Sequence[str] | None = None,
    represented_external_roots: Sequence[str] | None = None,
    external_root_images: Sequence[str] | None = None,
    prior_run: os.PathLike[str] | str | None = None,
    prior_lock: os.PathLike[str] | str | None = None,
    baseline_profile: str | None = None,
    update_status: str | None = None,
    update_decision: str | None = None,
    update_receipt: os.PathLike[str] | str | None = None,
    update_receipt_sha256: str | None = None,
    update_source: str | None = None,
    update_ref: str | None = None,
) -> Path:
    """Create a private ARI run and return its absolute directory."""

    if profile not in _PROFILE_CHOICES:
        raise RunError(f"unsupported profile {profile!r}")
    topology = topology or ("solo-single" if profile == "survey" else "solo-repeat")
    if topology not in _TOPOLOGY_CHOICES:
        raise RunError(f"unsupported topology {topology!r}")
    if topology == "solo-single" and profile != "survey":
        raise RunError("solo-single topology is valid only for the Survey profile")
    if budget_minutes is not None and (
        isinstance(budget_minutes, bool) or budget_minutes <= 0
    ):
        raise RunError("budget_minutes must be a positive integer when supplied")
    for label, value in (
        ("runtime_ttl_seconds", runtime_ttl_seconds),
        ("external_ttl_seconds", external_ttl_seconds),
    ):
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise RunError(f"{label} must be a non-negative integer")
    requested_actions = sorted(set(allowed_actions or []))
    unknown_actions = sorted(set(requested_actions) - set(_ACTION_CHOICES))
    if unknown_actions:
        raise RunError(f"unsupported action authorization(s): {unknown_actions}")
    project_root = Path(root).expanduser().resolve(strict=True)
    if not project_root.is_dir():
        raise RunError(f"project root is not a directory: {project_root}")
    methodology = _methodology_provenance()
    update_receipt_payload: bytes | None = None
    verified_awareness: dict[str, Any] | None = None
    if update_receipt is not None:
        update_receipt_payload, verified_awareness = _verify_update_receipt(
            update_receipt,
            subject_root=project_root,
            trusted_source=update_source,
            trusted_ref=update_ref,
        )
        derived_status = str(verified_awareness["status"])
        if update_status is not None and update_status != derived_status:
            raise RunError(
                "--update-status conflicts with the verified update receipt; status is receipt-derived"
            )
        derived_receipt_sha256 = str(verified_awareness["receipt_sha256"])
        if (
            update_receipt_sha256 is not None
            and update_receipt_sha256 != derived_receipt_sha256
        ):
            raise RunError(
                "--update-receipt-sha256 conflicts with the imported update receipt"
            )
        selected_update_status = derived_status
    else:
        if any(
            value is not None
            for value in (
                update_status,
                update_decision,
                update_receipt_sha256,
                update_source,
                update_ref,
            )
        ):
            raise RunError(
                "update preflight metadata requires --update-receipt; free-standing status, "
                "decision, source, ref, or digest assertions are not trusted"
            )
        selected_update_status = (
            "not_checked" if methodology.get("managed_install") is True else "unmanaged"
        )
    if methodology.get("managed_install") is True and selected_update_status == "unmanaged":
        raise RunError("managed ARI installation cannot import an unmanaged update receipt")
    if methodology.get("managed_install") is False and selected_update_status != "unmanaged":
        raise RunError("unmanaged ARI source cannot import a managed-install update receipt")
    selected_update_decision = update_decision or (
        "not_applicable"
        if selected_update_status == "unmanaged"
        else "continue_without_update"
    )
    if selected_update_status not in _UPDATE_STATUS_CHOICES:
        raise RunError(f"unsupported update status {selected_update_status!r}")
    if selected_update_decision not in _UPDATE_DECISION_CHOICES:
        raise RunError(f"unsupported update decision {selected_update_decision!r}")
    if selected_update_status == "unmanaged" and selected_update_decision != "not_applicable":
        raise RunError("unmanaged update status requires the not_applicable decision")
    if selected_update_status != "unmanaged" and selected_update_decision == "not_applicable":
        raise RunError("not_applicable update decision is valid only for unmanaged status")
    if selected_update_decision == "auto_updated_reloaded_before_run" and selected_update_status != "up_to_date":
        raise RunError(
            "auto_updated_reloaded_before_run requires up_to_date status after the reload"
        )
    if selected_update_decision == "deferred" and selected_update_status not in {
        "update_available",
        "local_changed",
        "local_source_dirty",
        "provenance_mismatch",
        "error",
    }:
        raise RunError("deferred update decision contradicts the recorded update status")
    if verified_awareness is not None:
        verified_awareness["decision"] = selected_update_decision
        methodology["update_awareness"] = verified_awareness
    else:
        methodology["update_awareness"] = {
            "ari_run_checked_for_updates": False,
            "basis": "offline_default",
            "decision": selected_update_decision,
            "network_used": False,
            "receipt": None,
            "receipt_sha256": None,
            "status": selected_update_status,
        }
    prior = _preflight_prior_custody(
        project_root,
        prior_run=prior_run,
        prior_lock=prior_lock,
        baseline_profile=baseline_profile,
    )
    if profile == "incremental" and prior is None:
        raise RunError("incremental profile requires --prior-run or --prior-lock")
    if profile != "incremental" and prior is not None:
        raise RunError("prior custody options are valid only for the incremental profile")
    if profile != "incremental" and baseline_profile is not None:
        raise RunError("baseline_profile is valid only for the incremental profile")
    output_path = _resolve_intended_output(project_root, intended_output, prior)
    derived_output = _derived_output_exclusion(project_root, output_path)
    operator_excludes = sorted(set(exclude_globs or []))
    effective_excludes = sorted(
        set(operator_excludes) | ({derived_output} if derived_output is not None else set())
    )
    environment_records = _parse_descriptor_pairs(
        environment_descriptors, "environment descriptor"
    )
    tool_records = _parse_descriptor_pairs(tool_descriptors, "tool descriptor")
    opaque_external_roots = _parse_descriptor_pairs(
        represented_external_roots, "external root"
    )
    imaged_external_roots = _preflight_external_images(external_root_images)
    duplicate_external_ids = {item["id"] for item in opaque_external_roots} & {
        str(item["id"]) for item in imaged_external_roots
    }
    if duplicate_external_ids:
        raise RunError(f"duplicate external root id(s): {sorted(duplicate_external_ids)}")
    explicit_state = state_home is not None or bool(os.environ.get("ARI_STATE_HOME"))
    chosen_state = (
        Path(state_home).expanduser().resolve(strict=False)
        if state_home is not None
        else _default_state_home(project_root)
    )
    state_source = "operator_or_environment" if explicit_state else "secure_default"
    try:
        state = _secure_directory(chosen_state)
    except (OSError, RunError):
        if explicit_state:
            raise
        state = _secure_directory(_temporary_state_home())
        state_source = "secure_temp_fallback"
    if not explicit_state and state == _temporary_state_home():
        state_source = "secure_temp_fallback"
    if state == project_root:
        raise RunError("ARI state home cannot be the subject project root")
    if not explicit_state and _path_is_within(state, project_root):
        raise RunError("could not select an external default ARI state directory")
    identifier = _validate_run_id(run_id or _new_run_id())
    project_id = _project_id(project_root)
    runs_root = _secure_directory(state / "runs")
    project_runs = _secure_directory(runs_root / project_id)
    run_dir = project_runs / identifier
    try:
        run_dir.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise RunError(f"run already exists: {run_dir}") from exc
    run_dir = _secure_directory(run_dir, create=False)

    for name in (
        "declared",
        "diffs",
        "evidence",
        "external-roots",
        "packets",
        "reports",
        "snapshots",
    ):
        _secure_directory(run_dir / name)
    timestamp = utc_now()
    paths = _run_paths()
    run_document: dict[str, Any] = {
        "baseline_snapshot_id": None,
        "challenge_sweeps": [],
        "created_at": timestamp,
        "current_snapshot_id": None,
        "options": {
            "classify_vcs": classify_vcs,
            "derived_output_exclusion": derived_output,
            "exclude_globs": effective_excludes,
            "include_paths": sorted(set(include_paths or ["."])),
            "intended_output": str(output_path),
            "operator_exclude_globs": operator_excludes,
        },
        "paths": paths,
        "profile": profile,
        "project": {
            "id": project_id,
            "name": project_root.name,
            "root": str(project_root),
        },
        "record_schemas": {
            "claim": CLAIM_SCHEMA,
            "disagreement": DISAGREEMENT_SCHEMA,
            "edge": EDGE_SCHEMA,
            "evidence": EVIDENCE_SCHEMA,
        },
        "root": str(project_root),
        "run_id": identifier,
        "schema": RUN_SCHEMA,
        "state": "DRAFT",
        "state_home": str(state),
        "state_home_source": state_source,
        "status": "INITIALIZING",
        "methodology": methodology,
        "tool": {"name": "ari", "version": TOOL_VERSION},
        "topology": topology,
        "updated_at": timestamp,
        "universe_id": None,
        "validation_plan": {
            "closing_freshness_required": True,
            "challenge_sweep": {
                "applicable": profile != "survey",
                "closure_evidence": profile != "survey",
                "optional_same_lane": profile == "survey",
                "required": profile != "survey",
            },
            "final_zero_yield_challenge_sweep_required": profile != "survey",
            "machine_ledgers_before_prose": True,
            "results": [],
            "scenarios": [],
            "strict": True,
        },
        "validation_results": [],
    }
    atomic_write_json(run_dir / "run.json", run_document)

    try:
        if update_receipt_payload is not None:
            _write_read_only(
                run_dir / "declared" / "update-preflight.json",
                update_receipt_payload,
            )
        publication_prior = _capture_prior_publication(run_dir, output_path)
        if prior is not None and output_path == prior["canon_path"]:
            if publication_prior.get("sha256") != _sha256_bytes(bytes(prior["canon_bytes"])):
                raise RunError(
                    "prior canon destination changed after lock verification; refusing incremental import"
                )
        imaged_root_records = _import_external_images(run_dir, imaged_external_roots)
        external_root_records = [
            {
                "attestation_required": True,
                "id": record["id"],
                "locator": record["descriptor"],
                "representation": "OPAQUE_ATTESTED",
            }
            for record in opaque_external_roots
        ] + imaged_root_records
        external_root_records.sort(key=lambda value: str(value["id"]))
        inventory = scan_inventory(
            project_root,
            include_paths=include_paths,
            exclude_globs=effective_excludes,
            state_dir=state,
            classify_vcs=classify_vcs,
            captured_at=timestamp,
        )
        action_policy = {
            "build_test": False,
            "containers": False,
            "credentials": False,
            "dependency_install": False,
            "external_model_sharing": False,
            "live_system": False,
            "migrations": False,
            "network": False,
            "output_replace": False,
            "repo_scripts": False,
            "static_reads": True,
            "vcs": classify_vcs,
        }
        for action in requested_actions:
            action_policy[action] = True
        analysis_environment = [
            {
                "descriptor": (
                    f"os.name={os.name}; sys.platform={sys.platform}; "
                    f"python={platform.python_version()}"
                ),
                "id": "ari-coordinator-host",
                "scope": "analysis coordinator; not an attestation of the subject runtime",
                "source": "ari_runtime_metadata",
            },
            *environment_records,
        ]
        analysis_tools = [
            {
                "descriptor": f"ari custody and inventory scripts version {TOOL_VERSION}",
                "id": "ari",
                "source": "ari_runtime_metadata",
            },
            *tool_records,
        ]
        scope_document: dict[str, Any] = {
            "action_policy": action_policy,
            "analysis_policy": {
                "budget": {
                    "closure_override": False,
                    "wall_clock_minutes": budget_minutes,
                    "wall_clock_status": (
                        "OPERATOR_CAP" if budget_minutes is not None else "NO_CLI_CAP"
                    ),
                },
                "materiality": {
                    "basis": "OPERATOR" if materiality_policy else "ARI_DEFAULT_V1",
                    "policy": materiality_policy or _DEFAULT_MATERIALITY_POLICY,
                },
                "stop": {
                    "basis": "OPERATOR" if stop_policy else "ARI_DEFAULT_V1",
                    "policy": stop_policy or _DEFAULT_STOP_POLICY,
                },
                "ttl": {
                    "external_receipt_seconds": external_ttl_seconds,
                    "runtime_receipt_seconds": runtime_ttl_seconds,
                    "zero_means": "expires_at_capture",
                },
            },
            "allowed_actions": [
                "read_metadata",
                "read_and_hash_files",
                *(["local_git_metadata"] if classify_vcs else []),
                *requested_actions,
            ],
            "confidentiality": {
                "boundary": confidentiality_boundary
                or "canonical subject root and private ARI run custody",
                "external_sharing_boundary": external_sharing_boundary
                or "LOCAL_ONLY; no project content may leave the declared confidentiality boundary",
                "external_sharing_authorized": "external_model_sharing" in requested_actions,
                "file_contents_in_inventory": False,
                "secret_values": "never_record",
            },
            "content_policy": inventory["content_policy"],
            "created_at": timestamp,
            "exclude_globs": inventory["scope"]["exclude_globs"],
            "follow_symlinks": False,
            "include_paths": inventory["scope"]["include_paths"],
            "environment_descriptors": analysis_environment,
            "omission_policies": inventory["scope"]["omission_policies"],
            "profile": profile,
            "publication": {
                "derived_subject_path": derived_output,
                "excluded_from_subject_inventory": derived_output is not None,
                "intended_output": str(output_path),
                "prior_bytes": publication_prior,
                "relation_to_canonical_root": (
                    "inside_canonical_root" if derived_output is not None else "external"
                ),
                "replacement": {
                    "authorization_class": "output_replace",
                    "authorized": "output_replace" in requested_actions,
                    "existing_at_freeze": publication_prior["status"]
                    == "CAPTURED_DECLARED_NAVIGATION",
                    "requires_force_confirmation": True,
                },
            },
            "root_model": {
                "canonical_filesystem_root": str(project_root),
                "canonical_root_count": 1,
                "external_roots": external_root_records,
                "external_roots_policy": (
                    "not part of the canonical filesystem inventory; each root is either "
                    "opaque/attested or bound to a separately captured ari.inventory.v1 image"
                ),
            },
            "root": str(project_root),
            "run_id": identifier,
            "schema": SCOPE_SCHEMA,
            "state_home": str(state),
            "tool_descriptors": analysis_tools,
            "topology": topology,
        }
        atomic_write_json(run_dir / "scope.json", scope_document)
        scope_digest = _sha256_document(scope_document)
        snapshot_id = _new_snapshot_id()
        baseline_snapshot_id: str
        difference: dict[str, Any] | None
        incremental_metadata: dict[str, Any] | None = None
        if prior is not None:
            baseline_snapshot_id = str(prior["snapshot_id"])
            if baseline_snapshot_id == snapshot_id:
                raise RunError("new snapshot id collided with the imported baseline")
            incremental_metadata = _import_incremental_custody(run_dir, prior)
            difference = diff_inventories(prior["inventory"], inventory)
            difference.update(
                {
                    "from_snapshot_id": baseline_snapshot_id,
                    "generated_at": utc_now(),
                    "to_snapshot_id": snapshot_id,
                }
            )
        else:
            baseline_snapshot_id = snapshot_id
            difference = None
        snapshot = _build_snapshot(
            run_id=identifier,
            root=project_root,
            profile=profile,
            topology=topology,
            scope_sha256=scope_digest,
            inventory=inventory,
            snapshot_id=snapshot_id,
            parent_snapshot_id=baseline_snapshot_id if prior is not None else None,
            inventory_path=f"snapshots/{snapshot_id}/inventory.json",
            change=difference,
            collect_vcs=classify_vcs,
        )
        _persist_snapshot(run_dir, snapshot, inventory)
        if difference is not None and incremental_metadata is not None:
            difference_name = f"{baseline_snapshot_id}__{snapshot_id}.json"
            difference_path = run_dir / "diffs" / difference_name
            atomic_write_json(difference_path, difference)
            incremental_metadata["delta"] = _conservative_incremental_delta(
                prior["claim_ids"],
                {
                    "path": f"diffs/{difference_name}",
                    "sha256": _sha256_file(difference_path),
                },
            )
            run_document["incremental"] = incremental_metadata
            run_document["last_diff"] = f"diffs/{difference_name}"
        sections = _starter_sections(identifier, inventory)
        atomic_write_json(run_dir / "sections.json", sections)
        for ledger in ("edges.jsonl", "claims.jsonl", "disagreements.jsonl"):
            _atomic_write_bytes(run_dir / ledger, b"")
        _atomic_write_bytes(
            run_dir / "questions.md",
            (
                "# ARI Owner Questions\n\n"
                "No owner questions have been recorded yet. Preserve unresolved, "
                "load-bearing questions here and link them to claim or disagreement IDs.\n"
            ).encode("utf-8"),
        )
        _atomic_write_bytes(
            run_dir / "CANON.draft.md",
            _draft_bytes(
                run_id=identifier,
                snapshot_id=snapshot_id,
                profile=profile,
                topology=topology,
                universe_id=str(inventory["universe_id"]),
                root=project_root,
            ),
        )
        run_document.update(
            {
                "baseline_snapshot_id": baseline_snapshot_id,
                "current_snapshot_id": snapshot_id,
                "current_snapshot_sha256": _sha256_document(snapshot),
                "scope_sha256": scope_digest,
                "status": "DRAFT",
                "universe_id": inventory["universe_id"],
                "updated_at": utc_now(),
            }
        )
        atomic_write_json(run_dir / "run.json", run_document)
    except BaseException:
        run_document["status"] = "INITIALIZATION_FAILED"
        run_document["updated_at"] = utc_now()
        try:
            atomic_write_json(run_dir / "run.json", run_document)
        except OSError:
            pass
        raise
    return run_dir


def _open_run(run_dir: os.PathLike[str] | str) -> tuple[Path, dict[str, Any], dict[str, Any]]:
    directory = Path(run_dir).expanduser().resolve(strict=True)
    if not directory.is_dir():
        raise RunError(f"run directory is not a directory: {directory}")
    run = _load_object(directory / "run.json", RUN_SCHEMA)
    scope = _load_object(directory / "scope.json", SCOPE_SCHEMA)
    if run.get("run_id") != scope.get("run_id"):
        raise RunError("run.json and scope.json disagree on run_id")
    return directory, run, scope


def derive_authoring_scaffold(run_dir: os.PathLike[str] | str) -> dict[str, Any]:
    """Derive exact authoring data without mutating the run or its subject.

    The two custody files are captured with no-follow stable reads, checked
    against their semantic binding, and captured again before return.  The
    result contains ``AUTHOR_REQUIRED`` sentinels for semantic surfaces so it
    cannot accidentally masquerade as a completed Canon ledger.
    """

    directory = Path(run_dir).expanduser().resolve(strict=True)
    if not directory.is_dir():
        raise RunError(f"run directory is not a directory: {directory}")
    run_path = directory / "run.json"
    scope_path = directory / "scope.json"
    run_bytes = _read_stable_regular_file(run_path, "run custody")
    scope_bytes = _read_stable_regular_file(scope_path, "scope custody")
    run = _json_object_from_bytes(run_bytes, "run.json", RUN_SCHEMA)
    scope = _json_object_from_bytes(scope_bytes, "scope.json", SCOPE_SCHEMA)
    if run.get("run_id") != scope.get("run_id"):
        raise RunError("run.json and scope.json disagree on run_id")
    scope_document_sha256 = _sha256_document(scope)
    if run.get("scope_sha256") != scope_document_sha256:
        raise RunError("scope custody hash mismatch; policy or authority changed after capture")
    snapshot_id = run.get("current_snapshot_id")
    if not isinstance(snapshot_id, str) or not _SNAPSHOT_ID_RE.fullmatch(snapshot_id):
        raise RunError("run.json has no safe current snapshot id")

    result = authoring_scaffold(
        run,
        scope,
        scope_file_sha256=_sha256_bytes(scope_bytes),
        scope_document_sha256=scope_document_sha256,
    )
    if result.get("schema") != AUTHORING_SCAFFOLD_SCHEMA:
        raise RunError("internal authoring scaffold schema mismatch")

    # A pairwise read is not a filesystem transaction.  Re-capture both files
    # so a concurrent policy/run transition is detected instead of emitting a
    # mixed-generation scaffold.
    if _read_stable_regular_file(run_path, "run custody") != run_bytes:
        raise RunError("run.json changed while the authoring scaffold was derived")
    if _read_stable_regular_file(scope_path, "scope custody") != scope_bytes:
        raise RunError("scope.json changed while the authoring scaffold was derived")
    return result


def _explicit_derived_output_path(
    run_dir: Path,
    scope: Mapping[str, Any],
    raw_output: os.PathLike[str] | str,
    *,
    force: bool,
) -> Path:
    """Authorize one generated output without touching run/subject custody."""

    candidate = Path(raw_output).expanduser()
    candidate = Path(os.path.abspath(os.fspath(candidate)))
    try:
        leaf_metadata = os.lstat(candidate)
    except FileNotFoundError:
        leaf_metadata = None
    except OSError as exc:
        raise RunError(f"cannot inspect derived output {candidate}: {exc}") from exc
    if leaf_metadata is not None and stat.S_ISLNK(leaf_metadata.st_mode):
        raise RunError(f"refusing symlink as derived output: {candidate}")
    # Normalize platform aliases such as macOS /var -> /private/var before
    # checking the physical ancestry. The leaf itself was checked separately,
    # so an existing output symlink can never redirect replacement.
    candidate = candidate.resolve(strict=False)
    current = Path(candidate.anchor)
    for component in candidate.parts[1:]:
        current = current / component
        try:
            metadata = os.lstat(current)
        except FileNotFoundError:
            break
        except OSError as exc:
            raise RunError(f"cannot inspect derived output ancestry {current}: {exc}") from exc
        if stat.S_ISLNK(metadata.st_mode):
            raise RunError(f"refusing symlink in derived output ancestry: {current}")
    output = candidate.resolve(strict=False)
    root_raw = scope.get("root")
    if not isinstance(root_raw, str) or not root_raw:
        raise RunError("scope.json has no canonical root")
    project_root = Path(root_raw).expanduser().resolve(strict=True)
    if _path_is_within(output, run_dir):
        raise RunError(
            "derived output must remain outside run custody; use stdout or an external path"
        )
    if _path_is_within(output, project_root):
        raise RunError(
            "derived output must remain outside the read-only subject; use stdout or an external path"
        )
    if output.exists():
        metadata = os.lstat(output)
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise RunError(f"derived output is not a regular non-symlink file: {output}")
        if not force:
            raise RunError(f"derived output already exists; pass --force to replace it: {output}")
    return output


def write_authoring_scaffold(
    run_dir: os.PathLike[str] | str,
    output: os.PathLike[str] | str,
    *,
    output_format: str = "json",
    force: bool = False,
) -> Path:
    """Write only the explicitly named generated artifact outside custody."""

    directory = Path(run_dir).expanduser().resolve(strict=True)
    document = derive_authoring_scaffold(directory)
    scope_bytes = _read_stable_regular_file(directory / "scope.json", "scope custody")
    if _sha256_bytes(scope_bytes) != document["custody"]["scope_file_sha256"]:
        raise RunError("scope.json changed before derived output authorization")
    scope = _json_object_from_bytes(scope_bytes, "scope.json", SCOPE_SCHEMA)
    destination = _explicit_derived_output_path(directory, scope, output, force=force)
    if derive_authoring_scaffold(directory) != document:
        raise RunError("run or scope custody changed before derived output emission")
    if output_format == "json":
        payload = canonical_json_bytes(document)
    elif output_format == "scope-markdown":
        heading = "Scope, permissions, and limitations"
        payload = (str(document["exact_canon_bodies"][heading]) + "\n").encode("utf-8")
    else:
        raise RunError(f"unsupported derived output format: {output_format!r}")
    _atomic_write_bytes(destination, payload)
    return destination


def _load_snapshot_inventory(run_dir: Path, snapshot_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    if not _SNAPSHOT_ID_RE.fullmatch(snapshot_id):
        raise RunError(f"unsafe snapshot id: {snapshot_id!r}")
    directory = run_dir / "snapshots" / snapshot_id
    snapshot = _load_object(directory / "snapshot.json", SNAPSHOT_SCHEMA)
    inventory = _load_object(directory / "inventory.json", INVENTORY_SCHEMA)
    if snapshot.get("snapshot_id") != snapshot_id:
        raise RunError(f"snapshot directory and document id disagree: {snapshot_id}")
    if snapshot.get("inventory_id") != inventory.get("inventory_id"):
        raise RunError(f"snapshot and inventory disagree: {snapshot_id}")
    expected = snapshot.get("inventory", {}).get("sha256")
    if expected != _sha256_document(inventory):
        raise RunError(f"snapshot inventory custody hash mismatch: {snapshot_id}")
    return snapshot, inventory


def _require_regular_run_artifact(run_dir: Path, relative_path: str) -> Path:
    """Return a required run artifact without accepting a leaf symlink."""

    candidate = run_dir / relative_path
    try:
        metadata = os.lstat(candidate)
    except OSError as exc:
        raise RunError(f"required run artifact is unavailable: {relative_path}: {exc}") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise RunError(f"required run artifact must be a regular non-symlink file: {relative_path}")
    return candidate


def ready_run(run_dir: os.PathLike[str] | str) -> dict[str, Any]:
    """Handoff a fully authored, fresh run to the validator.

    Readiness is an explicit lifecycle transition, not a claim of closure.  It
    binds the handoff to the current scope/snapshot/inventory and refuses a
    subject that has drifted.  The validator remains the sole authority for a
    CURRENT result.
    """

    directory, run, scope = _open_run(run_dir)
    if (directory / "canon.lock.json").exists():
        raise RunError("run already has a canon lock; start an incremental run to revise it")
    already_ready = (
        run.get("state") == "READY_FOR_VALIDATION"
        and run.get("status") == "READY_FOR_VALIDATION"
        and run.get("ready_snapshot_id") == run.get("current_snapshot_id")
    )
    if run.get("state") not in {"DRAFT", "READY_FOR_VALIDATION"}:
        raise RunError(f"run state cannot transition to readiness: {run.get('state')!r}")
    if run.get("state") == "READY_FOR_VALIDATION" and not already_ready:
        raise RunError("incoherent READY_FOR_VALIDATION markers; refusing to rewrite custody")
    if run.get("status") == "INITIALIZATION_FAILED":
        raise RunError("run initialization failed and cannot be marked ready")

    for relative in (
        "CANON.draft.md",
        "claims.jsonl",
        "disagreements.jsonl",
        "edges.jsonl",
        "inventory.json",
        "run.json",
        "scope.json",
        "sections.json",
        "snapshot.json",
    ):
        _require_regular_run_artifact(directory, relative)

    snapshot_id = run.get("current_snapshot_id")
    if not isinstance(snapshot_id, str):
        raise RunError("run has no current snapshot")
    snapshot, inventory = _load_snapshot_inventory(directory, snapshot_id)
    current_snapshot = _load_object(directory / "snapshot.json", SNAPSHOT_SCHEMA)
    current_inventory = _load_object(directory / "inventory.json", INVENTORY_SCHEMA)
    if current_snapshot != snapshot:
        raise RunError("top-level snapshot does not match current versioned snapshot")
    if current_inventory != inventory:
        raise RunError("top-level inventory does not match current versioned inventory")

    scope_digest = _sha256_document(scope)
    snapshot_digest = _sha256_document(snapshot)
    if run.get("scope_sha256") != scope_digest or snapshot.get("scope_sha256") != scope_digest:
        raise RunError("scope custody hash mismatch; policy or authority changed after capture")
    if run.get("current_snapshot_sha256") != snapshot_digest:
        raise RunError("current snapshot custody hash mismatch")
    if snapshot.get("run_id") != run.get("run_id"):
        raise RunError("current snapshot belongs to a different run")
    if snapshot.get("profile") != run.get("profile") or snapshot.get("topology") != run.get("topology"):
        raise RunError("current snapshot disagrees with the run profile or topology")
    if snapshot.get("inventory_id") != inventory.get("inventory_id"):
        raise RunError("current snapshot and inventory identifiers disagree")
    if run.get("universe_id") != inventory.get("universe_id"):
        raise RunError("run and current inventory universes disagree")

    live_inventory = _scan_from_scope(run, scope)
    freshness = diff_inventories(inventory, live_inventory)
    if freshness.get("stale"):
        summary = freshness.get("summary", {})
        raise RunError(
            "subject changed after the current snapshot; inspect `ari_run.py diff`, "
            f"then refresh and re-examine before readiness (summary={summary})"
        )

    try:
        from ari_validate import submission_tree_digest, submission_tree_index

        submission_index = submission_tree_index(directory, scope)
        submission_sha256 = submission_tree_digest(submission_index)
    except (ImportError, OSError, ValueError) as exc:
        raise RunError(f"cannot seal authored validation submission: {exc}") from exc

    # Every explicit ready invocation is a new handoff. Recompute and rewrite
    # even when already READY so post-ready authoring can be deliberately
    # resealed, while silent edits are caught by the validator.
    ready_at = utc_now()
    run["analysis_staleness"] = {
        "basis_snapshot_id": snapshot_id,
        "current_snapshot_id": snapshot_id,
        "stale": False,
        "summary": freshness.get("summary", {}),
    }
    run["readiness"] = {
        "author_assertion": "artifacts are submitted for strict validation; this is not closure",
        "live_inventory_id": live_inventory.get("inventory_id"),
        "live_universe_id": live_inventory.get("universe_id"),
        "scope_sha256": scope_digest,
        "snapshot_id": snapshot_id,
        "snapshot_sha256": snapshot_digest,
        "submission_file_count": len(submission_index),
        "submission_sha256": submission_sha256,
        "verified_at": ready_at,
    }
    run["ready_at"] = ready_at
    run["ready_snapshot_id"] = snapshot_id
    run["state"] = "READY_FOR_VALIDATION"
    run["status"] = "READY_FOR_VALIDATION"
    run["updated_at"] = ready_at
    atomic_write_json(directory / "run.json", run)
    return {
        "ready_at": ready_at,
        "run_dir": str(directory),
        "run_id": run["run_id"],
        "schema": "ari.ready-result.v1",
        "snapshot_id": snapshot_id,
        "status": "READY_FOR_VALIDATION",
    }


def _scan_from_scope(run: Mapping[str, Any], scope: Mapping[str, Any]) -> dict[str, Any]:
    root = scope.get("root")
    if not isinstance(root, str):
        raise RunError("scope.json has no root")
    options = run.get("options", {})
    classify_vcs = options.get("classify_vcs", True) is not False if isinstance(options, Mapping) else True
    return scan_inventory(
        root,
        include_paths=scope.get("include_paths") if isinstance(scope.get("include_paths"), list) else None,
        exclude_globs=scope.get("exclude_globs") if isinstance(scope.get("exclude_globs"), list) else None,
        state_dir=scope.get("state_home") if isinstance(scope.get("state_home"), str) else None,
        classify_vcs=classify_vcs,
    )


def refresh_run(run_dir: os.PathLike[str] | str) -> dict[str, Any]:
    """Adopt a new snapshot and return its differential summary.

    This is a state transition, not a freshness-only check.  Even a byte-clean
    refresh receives a new snapshot ID, so examination artifacts bound to the
    prior ID must be re-examined or re-sealed.  Use ``diff`` or the validator's
    live check when no snapshot transition is intended.
    """

    directory, run, scope = _open_run(run_dir)
    previous_id = run.get("current_snapshot_id")
    if not isinstance(previous_id, str):
        raise RunError("run has no current snapshot")
    _, previous_inventory = _load_snapshot_inventory(directory, previous_id)
    inventory = _scan_from_scope(run, scope)
    difference = diff_inventories(previous_inventory, inventory)
    snapshot_id = _new_snapshot_id()
    difference.update(
        {
            "from_snapshot_id": previous_id,
            "generated_at": utc_now(),
            "to_snapshot_id": snapshot_id,
        }
    )
    scope_digest = _sha256_document(scope)
    root = Path(str(scope["root"])).resolve(strict=True)
    snapshot = _build_snapshot(
        run_id=str(run["run_id"]),
        root=root,
        profile=str(run.get("profile", "canon")),
        topology=str(run.get("topology", "solo-repeat")),
        scope_sha256=scope_digest,
        inventory=inventory,
        snapshot_id=snapshot_id,
        parent_snapshot_id=previous_id,
        inventory_path=f"snapshots/{snapshot_id}/inventory.json",
        change=difference,
        collect_vcs=(
            run.get("options", {}).get("classify_vcs", True) is not False
            if isinstance(run.get("options"), Mapping)
            else True
        ),
    )
    _persist_snapshot(directory, snapshot, inventory)
    difference_name = f"{previous_id}__{snapshot_id}.json"
    atomic_write_json(directory / "diffs" / difference_name, difference)
    closing_difference_name = difference_name
    if str(run.get("profile", "")).lower() == "incremental":
        incremental = run.get("incremental")
        baseline_id = run.get("baseline_snapshot_id")
        if not isinstance(incremental, dict) or not isinstance(baseline_id, str):
            raise RunError("incremental run lacks baseline custody during refresh")
        _, baseline_inventory = _load_snapshot_inventory(directory, baseline_id)
        closing_difference = diff_inventories(baseline_inventory, inventory)
        closing_difference.update(
            {
                "from_snapshot_id": baseline_id,
                "generated_at": utc_now(),
                "to_snapshot_id": snapshot_id,
            }
        )
        closing_difference_name = f"{baseline_id}__{snapshot_id}.json"
        closing_difference_path = directory / "diffs" / closing_difference_name
        atomic_write_json(closing_difference_path, closing_difference)
        prior_claim_ids = _incremental_prior_claim_ids(directory, incremental)
        incremental["delta"] = _conservative_incremental_delta(
            prior_claim_ids,
            {
                "path": f"diffs/{closing_difference_name}",
                "sha256": _sha256_file(closing_difference_path),
            },
        )
        incremental["refreshed_at"] = utc_now()
        incremental["refresh_reset"] = (
            "claim partition reset conservatively because the closing snapshot changed"
        )
        run["incremental"] = incremental
    run["current_snapshot_id"] = snapshot_id
    run["current_snapshot_sha256"] = _sha256_document(snapshot)
    run["last_diff"] = f"diffs/{closing_difference_name}"
    run["last_refresh_diff"] = f"diffs/{difference_name}"
    run["analysis_staleness"] = {
        "basis_snapshot_id": previous_id,
        "current_snapshot_id": snapshot_id,
        "stale": bool(difference["stale"]),
        "summary": difference["summary"],
    }
    run["universe_id"] = inventory["universe_id"]
    # A new snapshot ID invalidates every artifact binding even when the file
    # universe is byte-clean.  Refresh therefore always reopens authoring.
    run["state"] = "DRAFT"
    run["status"] = "STALE_RESCAN_REQUIRED"
    run.pop("ready_at", None)
    run.pop("ready_snapshot_id", None)
    run.pop("readiness", None)
    run["updated_at"] = utc_now()
    atomic_write_json(directory / "run.json", run)
    return {
        "diff": difference,
        "run_dir": str(directory),
        "run_id": run["run_id"],
        "schema": "ari.refresh-result.v1",
        "snapshot_id": snapshot_id,
        "stale": bool(difference["stale"]),
    }


def diff_run(
    run_dir: os.PathLike[str] | str,
    *,
    from_snapshot_id: str | None = None,
    to_snapshot_id: str | None = None,
) -> dict[str, Any]:
    """Compare stored snapshots, or compare a stored snapshot to live scope."""

    directory, run, scope = _open_run(run_dir)
    source_id = from_snapshot_id or run.get("current_snapshot_id")
    if not isinstance(source_id, str):
        raise RunError("run has no current snapshot")
    _, source_inventory = _load_snapshot_inventory(directory, source_id)
    if to_snapshot_id is None or to_snapshot_id == "live":
        target_id = "live"
        target_inventory = _scan_from_scope(run, scope)
    else:
        target_id = to_snapshot_id
        _, target_inventory = _load_snapshot_inventory(directory, target_id)
    result = diff_inventories(source_inventory, target_inventory)
    result.update(
        {
            "from_snapshot_id": source_id,
            "generated_at": utc_now(),
            "run_id": run.get("run_id"),
            "to_snapshot_id": target_id,
        }
    )
    return result


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Start, submit, refresh, or staleness-check a private Agentic Resonance Imaging run."
        )
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    start = subparsers.add_parser("start", help="create a new external ARI run workspace")
    start.add_argument("root_positional", nargs="?", default=".", help="project root")
    start.add_argument("--root", help="project root (named form)")
    start.add_argument("--state-home", help="override ARI_STATE_HOME")
    start.add_argument("--run-id", help="explicit safe run id (primarily for automation)")
    start.add_argument("--profile", choices=_PROFILE_CHOICES, default="canon")
    start.add_argument(
        "--topology",
        choices=_TOPOLOGY_CHOICES,
        default=None,
        help="analysis topology (default: solo-single for Survey; solo-repeat otherwise)",
    )
    start.add_argument("--include", action="append", default=[], help="relative include root; repeatable")
    start.add_argument("--exclude", action="append", default=[], help="relative exclusion glob; repeatable")
    start.add_argument("--no-vcs", action="store_true", help="disable optional local Git metadata")
    start.add_argument(
        "--materiality-policy",
        help="operator materiality rule frozen before discovery (default: conservative ARI v1 rule)",
    )
    start.add_argument(
        "--budget-minutes",
        type=int,
        help="wall-clock authoring budget; never overrides closure gates",
    )
    start.add_argument(
        "--stop-policy",
        help="operator stop rule frozen before discovery (default: evidence-defined closure)",
    )
    start.add_argument(
        "--output",
        help="intended derived canon path (default: ROOT/CANON.md or prior lock canon path)",
    )
    start.add_argument(
        "--runtime-ttl-seconds",
        type=int,
        default=_DEFAULT_RUNTIME_TTL_SECONDS,
        help=f"default runtime receipt TTL (default: {_DEFAULT_RUNTIME_TTL_SECONDS})",
    )
    start.add_argument(
        "--external-ttl-seconds",
        type=int,
        default=_DEFAULT_EXTERNAL_TTL_SECONDS,
        help=f"default external receipt TTL (default: {_DEFAULT_EXTERNAL_TTL_SECONDS})",
    )
    start.add_argument(
        "--confidentiality-boundary",
        help="explicit analysis data boundary",
    )
    start.add_argument(
        "--external-sharing-boundary",
        help="explicit boundary for any separately authorized external-model sharing",
    )
    start.add_argument(
        "--environment",
        action="append",
        default=[],
        metavar="ID=DESCRIPTOR",
        help="record an analysis/subject environment descriptor; repeatable",
    )
    start.add_argument(
        "--tool-descriptor",
        action="append",
        default=[],
        metavar="ID=DESCRIPTOR",
        help="record a tool/version descriptor; repeatable",
    )
    start.add_argument(
        "--external-root",
        action="append",
        default=[],
        metavar="ID=LOCATOR",
        help="declare an opaque/attested external root; it is never scanned into the canonical root",
    )
    start.add_argument(
        "--external-root-image",
        action="append",
        default=[],
        metavar="ID=INVENTORY_JSON",
        help="import a separately captured ari.inventory.v1 for an external root; repeatable",
    )
    start.add_argument(
        "--prior-run",
        help="finalized prior ARI run to import (required with incremental unless --prior-lock)",
    )
    start.add_argument(
        "--prior-lock",
        help="prior ari.canon_lock.v1 to import (required with incremental unless --prior-run)",
    )
    start.add_argument(
        "--baseline-profile",
        choices=_BASELINE_PROFILE_CHOICES,
        help="require the imported lock to target this Canon/Deep/Assurance profile",
    )
    start.add_argument(
        "--update-status",
        choices=_UPDATE_STATUS_CHOICES,
        help="optional consistency assertion; verified status is derived from --update-receipt",
    )
    start.add_argument(
        "--update-decision",
        choices=_UPDATE_DECISION_CHOICES,
        help="record the operator decision from the already-completed update preflight",
    )
    start.add_argument(
        "--update-receipt",
        help="import and verify an ari.update-preflight.v1 receipt without network access",
    )
    start.add_argument(
        "--update-receipt-sha256",
        help="optional consistency assertion for --update-receipt (never accepted by itself)",
    )
    start.add_argument(
        "--update-source",
        help="trusted source used to create --update-receipt; exact value is hashed, not persisted",
    )
    start.add_argument(
        "--update-ref",
        help="trusted ref used to create --update-receipt; exact value is hashed, not persisted",
    )
    start.add_argument(
        "--allow-action",
        action="append",
        choices=_ACTION_CHOICES,
        default=[],
        help="record an operator-authorized action class; repeatable (never grants host permission)",
    )
    start.add_argument("--json", action="store_true", help="print a JSON start result")

    ready = subparsers.add_parser(
        "ready",
        help="freshness-check and submit authored artifacts for strict validation",
    )
    ready.add_argument("run_positional", nargs="?", default=".", help="ARI run directory")
    ready.add_argument("--run", help="ARI run directory (named form)")
    ready.add_argument("--json", action="store_true", help="print the readiness result as JSON")

    derive = subparsers.add_parser(
        "derive",
        help="emit an exact deterministic authoring scaffold without mutating run or subject",
    )
    derive.add_argument("run_positional", nargs="?", default=".", help="ARI run directory")
    derive.add_argument("--run", help="ARI run directory (named form)")
    derive.add_argument(
        "--format",
        choices=("json", "scope-markdown"),
        default="json",
        help="emit the full scaffold JSON or exact Scope chapter body",
    )
    derive.add_argument(
        "-o",
        "--output",
        help="write only this explicit external generated artifact (default: stdout)",
    )
    derive.add_argument(
        "--force",
        action="store_true",
        help="replace an existing regular --output file; run and subject paths remain forbidden",
    )

    refresh = subparsers.add_parser(
        "refresh",
        help="adopt a new snapshot ID (not a freshness-only check; re-sealing is required)",
    )
    refresh.add_argument("run_positional", nargs="?", default=".", help="ARI run directory")
    refresh.add_argument("--run", help="ARI run directory (named form)")
    refresh.add_argument("--json", action="store_true", help="print the full refresh result")
    refresh.add_argument(
        "--fail-on-change",
        action="store_true",
        help="return exit status 3 when the previous snapshot was stale",
    )

    difference = subparsers.add_parser("diff", help="compare a snapshot to live scope or another snapshot")
    difference.add_argument("run_positional", nargs="?", default=".", help="ARI run directory")
    difference.add_argument("--run", help="ARI run directory (named form)")
    difference.add_argument("--from-snapshot", help="source snapshot id (default: current)")
    difference.add_argument("--to-snapshot", help="target snapshot id (default: live)")
    difference.add_argument("-o", "--output", help="write the diff JSON atomically")
    difference.add_argument(
        "--fail-on-change",
        action="store_true",
        help="return exit status 3 when stale",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    old_umask = os.umask(0o077)
    try:
        args = _parser().parse_args(argv)
        if args.command == "start":
            run_dir = start_run(
                args.root or args.root_positional,
                state_home=args.state_home,
                run_id=args.run_id,
                profile=args.profile,
                topology=args.topology,
                include_paths=args.include or None,
                exclude_globs=args.exclude,
                classify_vcs=not args.no_vcs,
                allowed_actions=args.allow_action,
                materiality_policy=args.materiality_policy,
                budget_minutes=args.budget_minutes,
                stop_policy=args.stop_policy,
                intended_output=args.output,
                runtime_ttl_seconds=args.runtime_ttl_seconds,
                external_ttl_seconds=args.external_ttl_seconds,
                confidentiality_boundary=args.confidentiality_boundary,
                external_sharing_boundary=args.external_sharing_boundary,
                environment_descriptors=args.environment,
                tool_descriptors=args.tool_descriptor,
                represented_external_roots=args.external_root,
                external_root_images=args.external_root_image,
                prior_run=args.prior_run,
                prior_lock=args.prior_lock,
                baseline_profile=args.baseline_profile,
                update_status=args.update_status,
                update_decision=args.update_decision,
                update_receipt=args.update_receipt,
                update_receipt_sha256=args.update_receipt_sha256,
                update_source=args.update_source,
                update_ref=args.update_ref,
            )
            if args.json:
                run = _load_object(run_dir / "run.json", RUN_SCHEMA)
                result = {
                    "run_dir": str(run_dir),
                    "run_id": run["run_id"],
                    "schema": "ari.start-result.v1",
                    "snapshot_id": run["current_snapshot_id"],
                    "status": run["status"],
                }
                sys.stdout.buffer.write(canonical_json_bytes(result))
            else:
                print(run_dir)
            return 0

        if args.command == "refresh":
            result = refresh_run(args.run or args.run_positional)
            if args.json:
                sys.stdout.buffer.write(canonical_json_bytes(result))
            else:
                print(
                    f"{result['run_dir']} snapshot={result['snapshot_id']} "
                    f"stale={str(result['stale']).lower()}"
                )
            return 3 if args.fail_on_change and result["stale"] else 0

        if args.command == "ready":
            result = ready_run(args.run or args.run_positional)
            if args.json:
                sys.stdout.buffer.write(canonical_json_bytes(result))
            else:
                print(
                    f"{result['run_dir']} snapshot={result['snapshot_id']} "
                    "status=READY_FOR_VALIDATION"
                )
            return 0

        if args.command == "derive":
            selected_run = args.run or args.run_positional
            if args.force and not args.output:
                raise RunError("--force requires --output")
            if args.output:
                destination = write_authoring_scaffold(
                    selected_run,
                    args.output,
                    output_format=args.format,
                    force=args.force,
                )
                print(destination)
                return 0
            document = derive_authoring_scaffold(selected_run)
            if args.format == "json":
                sys.stdout.buffer.write(canonical_json_bytes(document))
            else:
                heading = "Scope, permissions, and limitations"
                print(document["exact_canon_bodies"][heading])
            return 0

        result = diff_run(
            args.run or args.run_positional,
            from_snapshot_id=args.from_snapshot,
            to_snapshot_id=args.to_snapshot,
        )
        if args.output:
            atomic_write_json(args.output, result)
            print(str(Path(args.output).expanduser().resolve(strict=False)))
        else:
            sys.stdout.buffer.write(canonical_json_bytes(result))
        return 3 if args.fail_on_change and result["stale"] else 0
    except (RunError, OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ARI_RUN ERROR: {exc}", file=sys.stderr)
        return 2
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    raise SystemExit(main())
