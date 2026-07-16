#!/usr/bin/env python3
"""Validate an Agentic Resonance Imaging run.

The validator is deliberately stdlib-only and fail-closed.  It does not try to
decide whether prose *sounds* true: it checks the custody chain that permits a
canon to make claims at all.  ``validate_run`` is also the supported API used
by :mod:`ari_finalize`.
"""

from __future__ import annotations

import argparse
import datetime as _datetime
import fnmatch
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Mapping, Sequence

from ari_doctor import ExecutionCustodyError, execution_custody
from ari_derived import (
    CANON_SURFACE_HEADINGS,
    CANON_SURFACE_IDS,
    CANON_VALIDATOR_DERIVED_SURFACES,
    canon_surface_id as _canon_surface_id,
    heading_key as _heading_key,
    scope_surface_markdown as _scope_surface_markdown,
    scope_surface_summary as _scope_surface_summary,
    scope_surface_summary_digest as _scope_surface_summary_digest,
)


SCHEMAS = {
    "run.json": "ari.run.v1",
    "scope.json": "ari.scope.v1",
    "snapshot.json": "ari.snapshot.v1",
    "inventory.json": "ari.inventory.v1",
    "sections.json": "ari.sections.v1",
}
LINE_SCHEMAS = {
    "edges.jsonl": "ari.edge.v1",
    "claims.jsonl": "ari.claim.v1",
    "disagreements.jsonl": "ari.disagreement.v1",
}
COVERAGE_SCHEMA = "ari.coverage.v1"
VALIDATION_SCHEMA = "ari.validation.v1"
CANON_LOCK_SCHEMA = "ari.canon_lock.v1"
INVENTORY_DIFF_SCHEMA = "ari.inventory-diff.v1"
NEGATIVE_SEARCH_INVOCATION_SCHEMA = "ari.negative-search-invocation.v1"
NEGATIVE_SEARCH_PATTERNS_SCHEMA = "ari.negative-search-patterns.v1"
CHALLENGE_METHOD_SCHEMA = "ari.challenge-method.v1"
NEGATIVE_SEARCH_PATHS_SCHEMA = "ari.negative-search-paths.v1"
NEGATIVE_SEARCH_RESULT_SCHEMA = "ari.negative-search-result.v1"
NEGATIVE_SEARCH_DIGEST_PLACEHOLDER = "{{ARI_NEGATIVE_SEARCH_INVOCATION_SHA256}}"
CLAIM_ID_RE = re.compile(r"^ARI-C-[A-Za-z0-9][A-Za-z0-9_.:-]*$")
CLAIM_CITATION_RE = re.compile(r"\[(ARI-C-[A-Za-z0-9][A-Za-z0-9_.:-]*)\]")
DISAGREEMENT_ID_RE = re.compile(r"^ARI-D-[A-Za-z0-9][A-Za-z0-9_.:-]*$")
DISAGREEMENT_CITATION_RE = re.compile(r"\[(ARI-D-[A-Za-z0-9][A-Za-z0-9_.:-]*)\]")
EVIDENCE_ID_RE = re.compile(r"^ARI-V-[A-Za-z0-9][A-Za-z0-9_.:-]*$")
EDGE_ID_RE = re.compile(r"^ARI-E-[A-Za-z0-9][A-Za-z0-9_.:-]*$")
PASS_ID_RE = re.compile(r"^ARI-P-[A-Za-z0-9][A-Za-z0-9_.:-]*$")
CHALLENGE_ID_RE = re.compile(r"^ARI-CH-[A-Za-z0-9][A-Za-z0-9_.:-]*$")
SCENARIO_ID_RE = re.compile(r"^ARI-SC-[A-Za-z0-9][A-Za-z0-9_.:-]*$")
EXTERNAL_ROOT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
STRONG_CLAIM_STATUSES = {"corroborated"}
OPEN_DISAGREEMENT_STATUSES = {"open", "unresolved", "unknown", "disputed"}
FULL_PROFILES = {"assurance", "canon", "deep", "full", "incremental"}
CANON_GRADE_PROFILES = {"canon", "deep", "assurance"}
TOPOLOGIES = {
    "solo-single",
    "solo-repeat",
    "parallel-same-model",
    "cross-model",
    "cross-model-cross-method",
}
EVIDENCE_BASES = {
    "DECLARED",
    "STATIC_DIRECT",
    "STATIC_DERIVED",
    "OBSERVED_CONTROLLED",
    "OBSERVED_LIVE",
    "EXTERNAL_ATTESTED",
}
APPLICABILITY_STATES = {"EXACT", "CONDITIONAL", "UNCERTAIN"}
SOURCE_EVIDENCE_KINDS = {"source", "code", "config", "schema", "documentation", "doc"}
EXECUTION_EVIDENCE_KINDS = {
    "command",
    "test",
    "runtime",
    "controlled",
    "live",
    "trace",
    "negative_search",
}
ATTESTATION_EVIDENCE_KINDS = {"attestation"}
EVIDENCE_KINDS = SOURCE_EVIDENCE_KINDS | EXECUTION_EVIDENCE_KINDS | ATTESTATION_EVIDENCE_KINDS
CHALLENGE_METHOD_KINDS = {"inventory_rescan", "negative_space_search"}
ACTION_CLASSES = {
    "build_test",
    "containers",
    "credentials",
    "dependency_install",
    "external_model_sharing",
    "live_system",
    "migrations",
    "network",
    "repo_scripts",
    "static_reads",
    "vcs",
}
DYNAMIC_VALIDATION_ACTION_CLASSES = {
    "build_test",
    "containers",
    "live_system",
    "migrations",
    "repo_scripts",
}
TERMINAL_DISPOSITION_STATES = {
    "BINARY",
    "DUPLICATE",
    "EXCLUDED",
    "GENERATED",
    "INACCESSIBLE",
    "INVENTORY_ONLY",
    "OPAQUE",
    "OUT_OF_SCOPE",
    "SYMLINK",
    "VENDORED",
}


class ValidationFailure(RuntimeError):
    """Raised for a malformed artifact that cannot safely be interpreted."""


@dataclass(frozen=True)
class ValidationResult:
    status: str
    ok: bool
    coverage: dict[str, Any]
    errors: tuple[str, ...]
    warnings: tuple[str, ...]


class _Recorder:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.blockers: list[str] = []
        self.incomplete: list[str] = []
        self.stale: list[str] = []
        self.qualifications: list[str] = []

    def error(self, message: str, category: str = "blocker") -> None:
        self.errors.append(message)
        bucket = self.blockers if category == "blocker" else getattr(self, category)
        bucket.append(message)

    def warn(self, message: str) -> None:
        self.warnings.append(message)

    def qualify(self, message: str) -> None:
        self.qualifications.append(message)


def _utc_now() -> str:
    return _datetime.datetime.now(_datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_time(value: str) -> _datetime.datetime | None:
    try:
        parsed = _datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(_datetime.timezone.utc)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json_bytes(value: Any) -> bytes:
    return (
        json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        + "\n"
    ).encode("ascii")


def _ordered_string_list_digest(values: Sequence[str]) -> str:
    return _sha256_bytes(
        json.dumps(list(values), separators=(",", ":"), ensure_ascii=True).encode(
            "ascii"
        )
    )


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _canonical_id_list(values: Iterable[str]) -> list[str]:
    return sorted(set(values))


def _id_list_json(values: Iterable[str]) -> str:
    return json.dumps(_canonical_id_list(values), ensure_ascii=True, separators=(",", ":"))


def _id_list_digest(values: Iterable[str]) -> str:
    return _sha256_bytes(_id_list_json(values).encode("utf-8"))


def _claim_disposition_digest(dispositions: Sequence[Mapping[str, Any]]) -> str:
    normalized = sorted(
        (
            {
                "claim_id": _identifier(record, "claim_id") or "",
                "disagreement_ids": sorted(
                    _reference_values(record, (), ("disagreement_ids",))
                ),
                "evidence_ids": sorted(
                    _reference_values(record, (), ("evidence_ids",))
                ),
                "state": (_identifier(record, "state", "disposition") or "").upper(),
            }
            for record in dispositions
        ),
        key=lambda record: record["claim_id"],
    )
    return _sha256_bytes(
        json.dumps(
            normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")
    )


def _effective_profile(run: Mapping[str, Any]) -> str:
    """Return the inspection contract selected by the run.

    Incremental is a refresh mode, not an inspection-strength downgrade.  It
    inherits an explicitly bound target/baseline profile and otherwise fails
    closed to Canon's gates.
    """

    profile = (_identifier(run, "profile") or "canon").lower()
    if profile != "incremental":
        return "canon" if profile == "full" else profile
    incremental = run.get("incremental")
    if isinstance(incremental, dict):
        for name in ("target_profile", "baseline_profile"):
            candidate = _identifier(incremental, name)
            if candidate and candidate.lower() in CANON_GRADE_PROFILES:
                return candidate.lower()
    return "canon"


def _atomic_json(path: Path, value: Mapping[str, Any]) -> None:
    data = (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    temporary_path = Path(temporary)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, path)
        try:
            directory_fd = os.open(path.parent, os.O_RDONLY)
        except OSError:
            directory_fd = None
        if directory_fd is not None:
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    finally:
        try:
            temporary_path.unlink()
        except FileNotFoundError:
            pass


def _load_json(path: Path, expected_schema: str, rec: _Recorder) -> dict[str, Any]:
    if not path.is_file():
        rec.error(f"missing required artifact: {path.name}")
        return {}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        rec.error(f"cannot parse {path.name}: {exc}")
        return {}
    if not isinstance(value, dict):
        rec.error(f"{path.name}: top level must be an object")
        return {}
    schema = value.get("schema")
    if schema != expected_schema:
        rec.error(f"{path.name}: schema must be {expected_schema!r}, got {schema!r}")
    return value


def _load_jsonl(path: Path, expected_schema: str, rec: _Recorder) -> list[dict[str, Any]]:
    if not path.is_file():
        rec.error(f"missing required artifact: {path.name}")
        return []
    result: list[dict[str, Any]] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        rec.error(f"cannot read {path.name}: {exc}")
        return []
    for number, raw in enumerate(lines, 1):
        if not raw.strip():
            continue
        try:
            value = json.loads(raw)
        except json.JSONDecodeError as exc:
            rec.error(f"{path.name}:{number}: invalid JSON: {exc.msg}")
            continue
        if not isinstance(value, dict):
            rec.error(f"{path.name}:{number}: record must be an object")
            continue
        if value.get("schema") != expected_schema:
            rec.error(
                f"{path.name}:{number}: schema must be {expected_schema!r}, "
                f"got {value.get('schema')!r}"
            )
        value["__line__"] = number
        result.append(value)
    return result


def _list_field(value: Mapping[str, Any], names: Sequence[str]) -> list[Any]:
    for name in names:
        candidate = value.get(name)
        if isinstance(candidate, list):
            return candidate
    return []


def _identifier(value: Mapping[str, Any], *names: str) -> str | None:
    for name in names:
        candidate = value.get(name)
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    return None


def _bool(value: Any) -> bool:
    return value is True


def _safe_relative(base: Path, raw: str, label: str, rec: _Recorder) -> Path | None:
    candidate = Path(raw)
    if candidate.is_absolute():
        rec.error(f"{label}: custody path must be relative: {raw!r}")
        return None
    resolved = (base / candidate).resolve(strict=False)
    try:
        resolved.relative_to(base.resolve())
    except ValueError:
        rec.error(f"{label}: path escapes its custody root: {raw!r}")
        return None
    return resolved


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _snapshot_entries(snapshot: Mapping[str, Any], rec: _Recorder) -> list[dict[str, Any]]:
    raw = snapshot.get("files", snapshot.get("entries", []))
    if isinstance(raw, dict):
        raw = [{"path": key, "sha256": val} for key, val in raw.items()]
    if not isinstance(raw, list):
        rec.error("snapshot.json: files/entries must be an array or path-to-hash object")
        return []
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            rec.error(f"snapshot.json: entry {index} must be an object")
            continue
        path = _identifier(item, "path", "file")
        digest = _identifier(item, "sha256", "hash")
        if not path or not digest:
            rec.error(f"snapshot.json: entry {index} requires path and sha256")
            continue
        if path in seen:
            rec.error(f"snapshot.json: duplicate path {path!r}")
            continue
        seen.add(path)
        if not SHA256_RE.fullmatch(digest):
            rec.error(f"snapshot.json: invalid sha256 for {path!r}")
        entries.append({"path": path, "sha256": digest})
    return entries


def _project_root(
    run_dir: Path,
    explicit_root: Path | None,
    run: Mapping[str, Any],
    scope: Mapping[str, Any],
    snapshot: Mapping[str, Any],
) -> Path | None:
    if explicit_root is not None:
        return explicit_root.resolve()
    for container, names in (
        (snapshot, ("root", "project_root")),
        (scope, ("root", "project_root")),
        (run, ("root", "project_root")),
    ):
        raw = _identifier(container, *names)
        if raw:
            path = Path(raw).expanduser()
            return (run_dir / path).resolve() if not path.is_absolute() else path.resolve()
    project = run.get("project")
    if isinstance(project, dict):
        raw = _identifier(project, "root")
        if raw:
            path = Path(raw).expanduser()
            return (run_dir / path).resolve() if not path.is_absolute() else path.resolve()
    return None


def _freshness(
    root: Path | None,
    snapshot: Mapping[str, Any],
    entries: Sequence[Mapping[str, Any]],
    rec: _Recorder,
) -> tuple[str, dict[str, str]]:
    freshness = snapshot.get("freshness", snapshot.get("staleness"))
    if not isinstance(freshness, dict):
        freshness = {}
    mode = str(
        freshness.get("mode", freshness.get("state", snapshot.get("freshness_mode", "verify")))
    ).lower()
    qualified = freshness.get("qualified") is True or snapshot.get("no_freshness_qualified") is True
    reason = _identifier(freshness, "reason", "qualification") or _identifier(
        snapshot, "freshness_qualification", "no_freshness_reason"
    )
    if mode in {"none", "not_checked", "unavailable", "qualified", "unassessed", "unknown"}:
        if qualified and reason:
            rec.qualify(f"snapshot freshness was explicitly not checked: {reason}")
            return "qualified", {}
        rec.error(
            "snapshot freshness is disabled without qualified=true and a non-empty reason",
            category="incomplete",
        )
        return "unverified", {}
    if mode in {"stale", "drifted", "changed"}:
        rec.error(
            f"snapshot declares stale state: {reason or _identifier(freshness, 'summary') or mode}",
            category="stale",
        )
    if root is None:
        rec.error("snapshot freshness cannot be checked: project root is absent", category="incomplete")
        return "unverified", {}
    if not root.is_dir():
        rec.error(f"snapshot project root is not a directory: {root}", category="stale")
        return "stale", {}
    if not entries:
        rec.error("snapshot has no file entries and no explicit no-freshness qualification", category="incomplete")
        return "unverified", {}

    current: dict[str, str] = {}
    for entry in entries:
        raw = str(entry["path"])
        path = _safe_relative(root, raw, "snapshot", rec)
        if path is None:
            continue
        if not path.is_file():
            rec.error(f"snapshot is stale: {raw!r} is missing or not a regular file", category="stale")
            continue
        try:
            digest = _sha256_file(path)
        except OSError as exc:
            rec.error(f"snapshot freshness read failed for {raw!r}: {exc}", category="stale")
            continue
        current[raw] = digest
        if digest != entry["sha256"]:
            rec.error(
                f"snapshot is stale: sha256 mismatch for {raw!r} "
                f"(recorded {entry['sha256']}, current {digest})",
                category="stale",
            )

    expected_git_head = _identifier(snapshot, "git_head", "commit")
    if expected_git_head:
        # Never trust freshness.current_git_head here: ari_run records that
        # value at capture time, so it cannot prove the live publication-boundary
        # ref.  Read only local Git metadata with an argv array and a scrubbed
        # Git environment; rev-parse does not run repository hooks or use the
        # network.
        git_environment = {
            key: value
            for key, value in os.environ.items()
            if key
            not in {
                "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                "GIT_CEILING_DIRECTORIES",
                "GIT_COMMON_DIR",
                "GIT_CONFIG_COUNT",
                "GIT_CONFIG_GLOBAL",
                "GIT_CONFIG_SYSTEM",
                "GIT_DIR",
                "GIT_INDEX_FILE",
                "GIT_OBJECT_DIRECTORY",
                "GIT_WORK_TREE",
            }
        }
        git_environment.update(
            {
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_OPTIONAL_LOCKS": "0",
                "GIT_TERMINAL_PROMPT": "0",
                "LC_ALL": "C",
            }
        )
        try:
            completed = subprocess.run(
                ["git", "-C", str(root), "rev-parse", "--verify", "HEAD"],
                check=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10,
                env=git_environment,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            rec.error(
                f"snapshot Git HEAD cannot be revalidated locally: {exc}",
                category="incomplete",
            )
        else:
            current_git_head = completed.stdout.strip().lower()
            if completed.returncode != 0 or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", current_git_head):
                rec.error(
                    "snapshot Git HEAD cannot be revalidated locally: git rev-parse failed",
                    category="incomplete",
                )
            elif expected_git_head.lower() != current_git_head:
                rec.error(
                    f"snapshot is stale: git head changed from {expected_git_head} to {current_git_head}",
                    category="stale",
                )
    return ("stale" if rec.stale else "current"), current


def _inventory_items(inventory: Mapping[str, Any], rec: _Recorder) -> list[dict[str, Any]]:
    raw = _list_field(inventory, ("items", "inventory"))
    result: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            rec.error(f"inventory.json: item {index} must be an object")
            continue
        item_id = _identifier(item, "id", "item_id", "path")
        if not item_id:
            rec.error(f"inventory.json: item {index} has no id or path")
            continue
        if item_id in seen:
            rec.error(f"inventory.json: duplicate item id {item_id!r}")
            continue
        seen.add(item_id)
        clone = dict(item)
        clone["__id__"] = item_id
        path = _identifier(item, "path", "file")
        kind = (_identifier(item, "kind", "type") or "").lower()
        status = _identifier(item, "status")
        if not path:
            rec.error(f"inventory.json: item {item_id!r} has no root-relative path")
        elif Path(path).is_absolute() or ".." in Path(path).parts:
            rec.error(f"inventory.json: item {item_id!r} has unsafe path {path!r}")
        if not kind:
            rec.error(f"inventory.json: item {item_id!r} has no kind")
        if not status:
            rec.error(f"inventory.json: item {item_id!r} has no status")
        if kind in {"file", "regular", "source", "config", "document"} and status == "ok":
            digest = _identifier(item, "sha256", "hash")
            if not digest or not SHA256_RE.fullmatch(digest):
                rec.error(f"inventory.json: regular file {item_id!r} lacks a valid sha256")
        result.append(clone)
    return result


def _entries_from_inventory(items: Sequence[Mapping[str, Any]], rec: _Recorder) -> list[dict[str, Any]]:
    """Use the immutable inventory as the snapshot file manifest.

    ``ari_run.py`` binds a snapshot to inventory.json rather than duplicating
    every file row in snapshot.json.  Only regular, hash-bearing items are
    freshness inputs; directories and explicitly opaque artifacts remain in
    the inventory/disposition denominator.
    """

    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in items:
        path = _identifier(item, "path", "file")
        digest = _identifier(item, "sha256", "hash")
        kind = (_identifier(item, "kind", "type") or "file").lower()
        if not path or not digest or kind not in {"file", "regular", "source", "config", "document"}:
            continue
        if path in seen:
            rec.error(f"inventory.json: duplicate snapshot-bearing path {path!r}")
            continue
        seen.add(path)
        if not SHA256_RE.fullmatch(digest):
            rec.error(f"inventory.json: invalid sha256 for {path!r}")
        entries.append({"path": path, "sha256": digest})
    return entries


def _snapshot_inventory_entry_check(
    items: Sequence[Mapping[str, Any]],
    entries: Sequence[Mapping[str, Any]],
    rec: _Recorder,
) -> None:
    inventory_entries = {
        str(item["path"]): str(item["sha256"])
        for item in items
        if isinstance(item.get("path"), str)
        and isinstance(item.get("sha256"), str)
        and (_identifier(item, "kind", "type") or "file").lower()
        in {"file", "regular", "source", "config", "document"}
    }
    snapshot_entries = {str(item["path"]): str(item["sha256"]) for item in entries}
    for path in sorted(set(inventory_entries) - set(snapshot_entries)):
        rec.error(f"snapshot.json omits hash-bearing inventory file {path!r}", category="stale")
    for path in sorted(set(snapshot_entries) - set(inventory_entries)):
        rec.error(f"snapshot.json contains file absent from bound inventory {path!r}", category="stale")
    for path in sorted(set(inventory_entries) & set(snapshot_entries)):
        if inventory_entries[path] != snapshot_entries[path]:
            rec.error(f"snapshot/inventory sha256 mismatch for {path!r}", category="stale")


def _live_inventory_check(
    root: Path | None,
    run_dir: Path,
    run: Mapping[str, Any],
    inventory: Mapping[str, Any],
    scope: Mapping[str, Any],
    rec: _Recorder,
) -> tuple[dict[str, str], dict[str, Any]]:
    """Re-enumerate the declared universe so added/removed paths cannot hide.

    Snapshot file hashes alone prove only the paths already named.  Closure
    additionally requires set equality with a fresh filesystem inventory under
    the frozen include/exclude policy.
    """

    if root is None or not root.is_dir():
        return {}, {}
    try:
        from ari_inventory import scan_inventory
    except ImportError as exc:
        rec.error(f"closing inventory rescan is unavailable: {exc}")
        return {}, {}
    include_paths = scope.get("include_paths", ["."])
    exclude_globs = scope.get("exclude_globs", [])
    if not isinstance(include_paths, list) or not all(isinstance(item, str) for item in include_paths):
        rec.error("scope.json: include_paths must be an array of strings")
        return {}, {}
    if not isinstance(exclude_globs, list) or not all(isinstance(item, str) for item in exclude_globs):
        rec.error("scope.json: exclude_globs must be an array of strings")
        return {}, {}
    try:
        options = run.get("options")
        classify_vcs = (
            options.get("classify_vcs", True) is not False
            if isinstance(options, Mapping)
            else True
        )
        current = scan_inventory(
            root,
            include_paths=include_paths,
            exclude_globs=exclude_globs,
            state_dir=(
                scope.get("state_home")
                if isinstance(scope.get("state_home"), str)
                else None
            ),
            classify_vcs=classify_vcs,
        )
    except (OSError, ValueError) as exc:
        rec.error(f"closing inventory rescan failed: {exc}", category="stale")
        return {}, {}

    def comparable(item: Mapping[str, Any]) -> dict[str, Any]:
        fields = (
            "kind",
            "mode",
            "size",
            "sha256",
            "status",
            "link_target",
            "target_relation",
            "target_kind",
            "cycle",
        )
        return {field: item.get(field) for field in fields if field in item}

    expected_items = {
        str(item.get("path")): item
        for item in inventory.get("items", [])
        if isinstance(item, dict) and isinstance(item.get("path"), str)
    }
    current_items = {
        str(item.get("path")): item
        for item in current.get("items", [])
        if isinstance(item, dict) and isinstance(item.get("path"), str)
    }
    for path in sorted(set(current_items) - set(expected_items)):
        rec.error(f"closing inventory is stale: newly discovered path {path!r}", category="stale")
    for path in sorted(set(expected_items) - set(current_items)):
        rec.error(f"closing inventory is stale: recorded path is gone {path!r}", category="stale")
    for path in sorted(set(expected_items) & set(current_items)):
        before = comparable(expected_items[path])
        after = comparable(current_items[path])
        if before != after:
            changed = sorted(set(before) | set(after))
            changed = [field for field in changed if before.get(field) != after.get(field)]
            rec.error(
                f"closing inventory is stale: {path!r} changed fields {changed}",
                category="stale",
            )
    if current.get("issues"):
        rec.error("closing inventory rescan encountered unreadable or unstable paths", category="stale")
    expected_omissions = {
        (str(item.get("path")), str(item.get("policy_id")))
        for item in inventory.get("omissions", [])
        if isinstance(item, dict)
    }
    current_omissions = {
        (str(item.get("path")), str(item.get("policy_id")))
        for item in current.get("omissions", [])
        if isinstance(item, dict)
    }
    if expected_omissions != current_omissions:
        rec.error("closing inventory omission set changed", category="stale")
    return (
        {
            path: str(item.get("sha256"))
            for path, item in current_items.items()
            if isinstance(item.get("sha256"), str)
        },
        current,
    )


def _snapshot_inventory_binding(
    run_dir: Path,
    snapshot: Mapping[str, Any],
    inventory_doc: Mapping[str, Any],
    rec: _Recorder,
) -> None:
    binding = snapshot.get("inventory")
    if binding is None:
        # Inline snapshot entries are a valid portable representation.
        if snapshot.get("files") is None and snapshot.get("entries") is None:
            rec.error("snapshot.json: missing inventory custody reference")
        return
    if not isinstance(binding, dict):
        rec.error("snapshot.json: inventory must be an object")
        return
    path_raw = _identifier(binding, "path", "file")
    expected = _identifier(binding, "sha256", "hash")
    schema = _identifier(binding, "schema")
    inventory_id = _identifier(binding, "id", "inventory_id")
    if schema != SCHEMAS["inventory.json"]:
        rec.error(
            f"snapshot.json: inventory.schema must be {SCHEMAS['inventory.json']!r}, got {schema!r}"
        )
    if inventory_id and inventory_id != _identifier(inventory_doc, "inventory_id", "id"):
        rec.error("snapshot.json: inventory id does not match inventory.json")
    if not path_raw or not expected:
        rec.error("snapshot.json: inventory custody requires path and sha256")
        return
    if not SHA256_RE.fullmatch(expected):
        rec.error("snapshot.json: inventory custody has invalid sha256")
        return
    path = _safe_relative(run_dir, path_raw, "snapshot inventory", rec)
    if path is None:
        return
    snapshot_id = _identifier(snapshot, "snapshot_id", "id")
    if not snapshot_id or "/" in snapshot_id or "\\" in snapshot_id or snapshot_id in {".", ".."}:
        rec.error("snapshot.json: unsafe or missing snapshot_id for inventory custody")
        return
    expected_path = (run_dir / "snapshots" / snapshot_id / "inventory.json").resolve()
    if path != expected_path:
        rec.error(
            "snapshot.json: inventory custody must resolve to "
            f"snapshots/{snapshot_id}/inventory.json"
        )
        return
    if not path.is_file():
        rec.error("snapshot.json: bound inventory file is missing")
        return
    if _sha256_file(path) != expected:
        rec.error("snapshot.json: immutable inventory sha256 does not match the closing snapshot", category="stale")
        return
    try:
        bound_inventory = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        rec.error(f"snapshot.json: cannot parse bound immutable inventory: {exc}")
        return
    if not isinstance(bound_inventory, dict) or bound_inventory.get("schema") != SCHEMAS["inventory.json"]:
        rec.error("snapshot.json: bound immutable inventory has the wrong schema")
        return
    if _identifier(bound_inventory, "inventory_id", "id") != _identifier(inventory_doc, "inventory_id", "id"):
        rec.error("snapshot.json: bound and current inventory IDs differ", category="stale")
    try:
        current_bytes = (run_dir / "inventory.json").read_bytes()
    except OSError as exc:
        rec.error(f"snapshot.json: cannot read current inventory.json: {exc}")
        return
    if _sha256_bytes(current_bytes) != expected:
        rec.error("current inventory.json differs from the bound closing inventory", category="stale")


def _sections(sections_doc: Mapping[str, Any], rec: _Recorder) -> list[dict[str, Any]]:
    raw = _list_field(sections_doc, ("sections",))
    result: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, section in enumerate(raw):
        if not isinstance(section, dict):
            rec.error(f"sections.json: section {index} must be an object")
            continue
        section_id = _identifier(section, "id", "section_id")
        if not section_id:
            rec.error(f"sections.json: section {index} has no id")
            continue
        if section_id in seen:
            rec.error(f"sections.json: duplicate section id {section_id!r}")
            continue
        seen.add(section_id)
        clone = dict(section)
        clone["__id__"] = section_id
        result.append(clone)
    return result


def _terminal_disposition(item: Mapping[str, Any]) -> tuple[bool, str | None]:
    disposition = item.get("terminal_disposition")
    if isinstance(disposition, dict):
        reason = _identifier(disposition, "reason", "rationale")
        status = _identifier(disposition, "status", "kind", "disposition")
        return bool(status and reason), reason
    if isinstance(disposition, str):
        reason = _identifier(item, "disposition_reason", "reason", "rationale")
        return bool(disposition.strip() and reason), reason
    disposition = item.get("disposition")
    if isinstance(disposition, dict) and disposition.get("terminal") is True:
        return bool(_identifier(disposition, "status", "kind") and _identifier(disposition, "reason", "rationale")), _identifier(
            disposition, "reason", "rationale"
        )
    return False, None


def _ownership(
    items: Sequence[Mapping[str, Any]],
    sections: Sequence[Mapping[str, Any]],
    sections_doc: Mapping[str, Any],
    valid_terminal_ids: set[str],
    rec: _Recorder,
) -> dict[str, int]:
    known_items = {str(item["__id__"]) for item in items}
    known_sections = {str(section["__id__"]) for section in sections}
    direct_owners: dict[str, set[str]] = {item_id: set() for item_id in known_items}
    for item in items:
        direct = _identifier(item, "section_id", "owner_section", "owned_by")
        if direct:
            direct_owners[str(item["__id__"])].add(direct)
    ownership_map = sections_doc.get("ownership", {})
    if not isinstance(ownership_map, dict):
        rec.error("sections.json: ownership must be an item-id to section-id object")
        ownership_map = {}
    mapped_owners: dict[str, set[str]] = {item_id: set() for item_id in known_items}
    for item_id, raw_owner in ownership_map.items():
        owner = raw_owner if isinstance(raw_owner, str) else _identifier(raw_owner, "section_id", "owner") if isinstance(raw_owner, dict) else None
        if item_id not in known_items:
            rec.error(f"sections.json: ownership names unknown inventory item {item_id!r}")
        elif not owner:
            rec.error(f"sections.json: ownership for {item_id!r} has no section id")
        else:
            mapped_owners[item_id].add(owner)
    listed_owners: dict[str, set[str]] = {item_id: set() for item_id in known_items}
    for section in sections:
        section_id = str(section["__id__"])
        raw_items = _list_field(section, ("inventory_items", "item_ids", "owns"))
        listed_here: list[str] = []
        for raw in raw_items:
            item_id = raw if isinstance(raw, str) else _identifier(raw, "id", "item_id", "path") if isinstance(raw, dict) else None
            if not item_id:
                rec.error(f"sections.json: {section_id!r} contains an invalid inventory item reference")
                continue
            if item_id not in known_items:
                rec.error(f"sections.json: {section_id!r} owns unknown inventory item {item_id!r}")
                continue
            listed_here.append(item_id)
            listed_owners[item_id].add(section_id)
        if len(listed_here) != len(set(listed_here)):
            rec.error(f"sections.json: {section_id!r} contains duplicate inventory item references")

    owners: dict[str, set[str]] = {item_id: set() for item_id in known_items}
    for item_id in known_items:
        declarations = direct_owners[item_id] | mapped_owners[item_id] | listed_owners[item_id]
        owners[item_id] = declarations
        for owner in declarations:
            if owner not in known_sections:
                rec.error(f"inventory item {item_id!r} names unknown owning section {owner!r}")
        if item_id in valid_terminal_ids:
            if mapped_owners[item_id] or listed_owners[item_id] or direct_owners[item_id]:
                rec.error(
                    f"inventory item {item_id!r} is terminally dispositioned but still appears in an ownership representation",
                    category="incomplete",
                )
            continue
        mapped = mapped_owners[item_id]
        listed = listed_owners[item_id]
        if len(mapped) != 1 or len(listed) != 1 or mapped != listed:
            rec.error(
                f"inventory item {item_id!r} ownership is not reciprocal between ownership map and section item_ids "
                f"(map={sorted(mapped)!r}, sections={sorted(listed)!r})",
                category="incomplete",
            )
        if direct_owners[item_id] and direct_owners[item_id] != mapped:
            rec.error(
                f"inventory item {item_id!r} direct owner contradicts reciprocal section ownership",
                category="incomplete",
            )

    exact_owner = terminal = accounted = missing = multiple = conflicting = 0
    for item in items:
        item_id = str(item["__id__"])
        count = len(owners[item_id])
        is_terminal = item_id in valid_terminal_ids
        if count == 1:
            exact_owner += 1
        if is_terminal:
            terminal += 1
        if count == 1 and not is_terminal:
            accounted += 1
        elif count == 0 and is_terminal:
            accounted += 1
        elif count == 0:
            missing += 1
            rec.error(
                f"inventory item {item_id!r} has neither one owning section nor a reasoned terminal disposition",
                category="incomplete",
            )
        elif count > 1:
            multiple += 1
            rec.error(
                f"inventory item {item_id!r} is owned by multiple sections: {sorted(owners[item_id])}",
                category="incomplete",
            )
        else:
            conflicting += 1
            rec.error(
                f"inventory item {item_id!r} is both section-owned and terminally disposed",
                category="incomplete",
            )
    return {
        "total": len(items),
        "exactly_one_section_owner": exact_owner,
        "reasoned_terminal_disposition": terminal,
        "accounted_exactly_once": accounted,
        "unaccounted": missing,
        "multiple_owners": multiple,
        "owner_disposition_conflicts": conflicting,
    }


def _policy_applies_to_item(policy: Mapping[str, Any], item: Mapping[str, Any]) -> bool:
    path = _identifier(item, "path", "file") or ""
    item_kind = (_identifier(item, "kind", "type") or "").lower()
    item_status = (_identifier(item, "status") or "").lower()
    policy_kind = (_identifier(policy, "kind", "selector_kind") or "").lower()
    selector = policy.get("selector")
    applies = False
    if policy_kind == "path_component" and isinstance(selector, str):
        applies = selector in PurePosixPath(path).parts
    elif policy_kind == "path_prefix" and isinstance(selector, str):
        normalized = selector.strip("/") or "."
        applies = normalized == "." or path == normalized or path.startswith(normalized + "/")
    elif policy_kind == "glob" and isinstance(selector, str):
        applies = fnmatch.fnmatchcase(path, selector)
        try:
            applies = applies or PurePosixPath(path).match(selector)
        except (TypeError, ValueError):
            pass
    elif policy_kind == "include_roots" and isinstance(selector, list) and all(
        isinstance(value, str) for value in selector
    ):
        def inside(prefix: str) -> bool:
            normalized = prefix.strip("/") or "."
            return normalized == "." or path == normalized or path.startswith(normalized + "/")

        applies = not any(inside(value) for value in selector)
    elif policy_kind in {"item_kind", "inventory_kind"} and isinstance(selector, str):
        applies = item_kind == selector.lower()
    elif policy_kind in {"item_status", "inventory_status"} and isinstance(selector, str):
        applies = item_status == selector.lower()
    elif policy_kind == "exact_path" and isinstance(selector, str):
        applies = path == selector
    if isinstance(policy.get("item_kind"), str):
        applies = applies and item_kind == str(policy["item_kind"]).lower()
    if isinstance(policy.get("item_status"), str):
        applies = applies and item_status == str(policy["item_status"]).lower()
    return applies


def _policy_supports_terminal_state(policy: Mapping[str, Any], item: Mapping[str, Any], state: str) -> bool:
    explicit = policy.get("terminal_states")
    if isinstance(explicit, list) and all(isinstance(value, str) for value in explicit):
        return state in {value.upper() for value in explicit}
    policy_kind = (_identifier(policy, "kind", "selector_kind") or "").lower()
    selector = policy.get("selector")
    if policy_kind in {"path_component", "path_prefix", "glob", "include_roots", "exact_path"}:
        return state in {"EXCLUDED", "OUT_OF_SCOPE"}
    if policy_kind in {"item_kind", "inventory_kind"}:
        selector_kind = str(selector or "").lower()
        return (
            state == "SYMLINK" and selector_kind == "symlink"
            or state == "BINARY" and selector_kind == "file"
            or state == "INVENTORY_ONLY"
        )
    if policy_kind in {"item_status", "inventory_status"}:
        return state in {"INACCESSIBLE", "OPAQUE", "INVENTORY_ONLY"}
    return False


def _scope_value(scope: Mapping[str, Any], dotted: str) -> tuple[bool, Any]:
    current: Any = scope
    for part in dotted.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return False, None
        current = current[part]
    return True, current


def _parse_exact_scope_rule(scope: Mapping[str, Any], rule: str) -> tuple[str | None, Any, bool]:
    match = re.fullmatch(r"scope\.([a-zA-Z0-9_.-]+)\s*=\s*(.+)", rule.strip())
    if not match:
        return None, None, False
    field, rendered = match.groups()
    try:
        expected = json.loads(rendered)
    except json.JSONDecodeError:
        expected = rendered.strip()
    exists, actual = _scope_value(scope, field)
    return field, actual, exists and actual == expected


def _scope_rule_applies_to_item(
    field: str,
    actual: Any,
    record: Mapping[str, Any],
    item: Mapping[str, Any],
    state: str,
) -> bool:
    path = _identifier(item, "path", "file") or ""
    kind = (_identifier(item, "kind", "type") or "").lower()
    if field == "follow_symlinks":
        return actual is False and kind == "symlink" and state == "SYMLINK"
    if field == "exclude_globs" and isinstance(actual, list):
        return state in {"EXCLUDED", "OUT_OF_SCOPE"} and any(
            isinstance(pattern, str) and fnmatch.fnmatchcase(path, pattern)
            for pattern in actual
        )
    if field == "include_paths" and isinstance(actual, list):
        normalized = [value.strip("/") or "." for value in actual if isinstance(value, str)]
        return state == "OUT_OF_SCOPE" and not any(
            value == "." or path == value or path.startswith(value + "/")
            for value in normalized
        )
    if field == "content_policy.file_contents_stored":
        return actual is False and kind == "file" and state == "INVENTORY_ONLY"
    if field.startswith("action_policy."):
        action_class = field.split(".", 1)[1]
        return (
            actual is False
            and state == "INACCESSIBLE"
            and _identifier(record, "required_action_class") == action_class
            and _identifier(record, "item_path") == path
        )
    return False


def _record_supports_terminal_disposition(
    record: Mapping[str, Any], item_id: str, state: str, reason: str
) -> bool:
    support = record.get("terminal_disposition_support", record.get("disposition_support"))
    return bool(
        isinstance(support, Mapping)
        and _identifier(support, "item_id", "unit_id") == item_id
        and (_identifier(support, "state", "status") or "").upper() == state
        and _identifier(support, "reason", "rationale") == reason
    )


def _evidence_related_to_item(receipt: Mapping[str, Any], item: Mapping[str, Any]) -> bool:
    item_id = str(item.get("__id__", _identifier(item, "id", "item_id") or ""))
    item_path = _identifier(item, "path", "file") or ""
    item_kind = (_identifier(item, "kind", "type") or "").lower()
    for container in (receipt, receipt.get("subject_identity")):
        if not isinstance(container, Mapping):
            continue
        ids = _reference_values(container, ("item_id", "unit_id"), ("item_ids", "unit_ids"))
        if item_id and item_id in ids:
            return True
        paths = _reference_values(container, ("path", "source_path"), ("paths", "source_paths"))
        if item_path in paths:
            return True
    if _evidence_kind(receipt) in SOURCE_EVIDENCE_KINDS:
        source = receipt.get("source") if isinstance(receipt.get("source"), dict) else receipt
        source_path, _ = _artifact_reference(source)
        if source_path == item_path:
            return True
        if item_kind == "directory" and source_path and (
            item_path == "." or source_path.startswith(item_path.rstrip("/") + "/")
        ):
            return True
    return False


def _claim_related_to_item(
    claim: Mapping[str, Any], item: Mapping[str, Any], evidence: Mapping[str, Mapping[str, Any]]
) -> bool:
    item_id = str(item.get("__id__", _identifier(item, "id", "item_id") or ""))
    item_path = _identifier(item, "path", "file") or ""
    ids = _reference_values(claim, ("item_id", "unit_id"), ("item_ids", "unit_ids"))
    paths = _reference_values(claim, ("source_path",), ("source_paths", "paths"))
    if (item_id and item_id in ids) or item_path in paths:
        return True
    return any(
        evidence_id in evidence and _evidence_related_to_item(evidence[evidence_id], item)
        for evidence_id in _reference_values(claim, (), ("evidence_ids",))
    )


def _terminal_disposition_integrity(
    items: Sequence[Mapping[str, Any]],
    sections_doc: Mapping[str, Any],
    scope: Mapping[str, Any],
    claims: Sequence[Mapping[str, Any]],
    evidence: Mapping[str, Mapping[str, Any]],
    rec: _Recorder,
) -> set[str]:
    """Resolve terminal-disposition authority and prevent evidence conflicts.

    A free-form policy label is not authority.  Every terminal disposition must
    resolve to the frozen scope or to current claim/evidence custody, and an
    artifact removed from semantic examination cannot simultaneously serve as
    source evidence for a material canon claim.
    """

    known_items = {str(item["__id__"]): item for item in items}
    known_claims = {
        claim_id: claim
        for claim in claims
        if (claim_id := _identifier(claim, "id", "claim_id")) is not None
    }
    known_evidence = set(evidence)
    policies = {
        policy_id: policy
        for policy in scope.get("omission_policies", [])
        if isinstance(policy, dict)
        if (policy_id := _identifier(policy, "id", "policy_id")) is not None
    } if isinstance(scope.get("omission_policies", []), list) else {}
    terminal_map = sections_doc.get("terminal_dispositions", {})
    if not isinstance(terminal_map, dict):
        return
    for item_id in sorted(set(terminal_map) - set(known_items)):
        rec.error(f"sections.json: terminal_dispositions names unknown inventory item {item_id!r}")

    terminal_records: list[tuple[str, Mapping[str, Any], Mapping[str, Any]]] = []
    valid_terminal_ids: set[str] = set()
    for item_id, item in known_items.items():
        raw: Any = terminal_map.get(item_id, item.get("terminal_disposition"))
        if raw is None:
            disposition = item.get("disposition")
            raw = disposition if isinstance(disposition, dict) and disposition.get("terminal") is True else None
        if raw is None:
            continue
        record = raw if isinstance(raw, dict) else item
        terminal_records.append((item_id, item, record))

        state = (_identifier(record, "status", "kind", "disposition", "state") or "").upper()
        reason = _identifier(record, "reason", "rationale")
        record_valid = True
        if state not in TERMINAL_DISPOSITION_STATES:
            rec.error(
                f"inventory item {item_id!r} has unsupported terminal disposition {state!r}",
                category="incomplete",
            )
            record_valid = False
        if not reason:
            rec.error(
                f"inventory item {item_id!r} terminal disposition requires a reason",
                category="incomplete",
            )
            record_valid = False

        resolved_basis = False
        policy_id = _identifier(record, "policy_id")
        if policy_id:
            policy = policies.get(policy_id)
            if policy is None:
                rec.error(
                    f"inventory item {item_id!r} terminal disposition names unknown frozen policy {policy_id!r}",
                    category="incomplete",
                )
                record_valid = False
            elif not _policy_applies_to_item(policy, item) or not _policy_supports_terminal_state(
                policy, item, state
            ):
                rec.error(
                    f"inventory item {item_id!r} terminal disposition policy {policy_id!r} does not select its exact kind/path/state",
                    category="incomplete",
                )
                record_valid = False
            else:
                resolved_basis = True

        scope_rule = _identifier(record, "scope_rule")
        if scope_rule:
            scope_field, actual, exact = _parse_exact_scope_rule(scope, scope_rule)
            if not exact or scope_field is None:
                rec.error(
                    f"inventory item {item_id!r} terminal disposition scope_rule does not resolve an exact frozen field=value: {scope_rule!r}",
                    category="incomplete",
                )
                record_valid = False
            elif not _scope_rule_applies_to_item(scope_field, actual, record, item, state):
                rec.error(
                    f"inventory item {item_id!r} terminal disposition scope_rule is not applicable to the exact item",
                    category="incomplete",
                )
                record_valid = False
            else:
                resolved_basis = True

        authorization_basis = _identifier(record, "authorization_basis")
        if authorization_basis:
            scope_field, actual, exact = _parse_exact_scope_rule(scope, authorization_basis)
            if not exact or scope_field is None or not scope_field.startswith("action_policy."):
                rec.error(
                    f"inventory item {item_id!r} terminal disposition has unresolved exact authorization_basis",
                    category="incomplete",
                )
                record_valid = False
            elif not _scope_rule_applies_to_item(scope_field, actual, record, item, state):
                rec.error(
                    f"inventory item {item_id!r} authorization_basis is not bound to the exact item path",
                    category="incomplete",
                )
                record_valid = False
            else:
                # Authorization describes why an observation could not be
                # performed; it is not by itself evidence that this exact item
                # has the claimed terminal state. A matching policy/scope
                # selector or disposition-supporting claim/evidence is still
                # required.
                pass

        for field_name, known_ids in (
            ("evidence_ids", known_evidence),
            ("claim_ids", set(known_claims)),
        ):
            if field_name not in record:
                continue
            raw_ids = record.get(field_name)
            if not isinstance(raw_ids, list) or not raw_ids or not all(
                isinstance(value, str) and value for value in raw_ids
            ):
                rec.error(
                    f"inventory item {item_id!r} terminal disposition {field_name} must be a non-empty id array",
                    category="incomplete",
                )
                continue
            unknown_ids = sorted(set(raw_ids) - known_ids)
            invalid_evidence_ids = sorted(
                evidence_id
                for evidence_id in raw_ids
                if field_name == "evidence_ids"
                and evidence_id in evidence
                and evidence[evidence_id].get("__valid__") is not True
            )
            if unknown_ids or invalid_evidence_ids:
                rec.error(
                    f"inventory item {item_id!r} terminal disposition has unresolved {field_name}: "
                    f"unknown={unknown_ids!r} invalid={invalid_evidence_ids!r}",
                    category="incomplete",
                )
                record_valid = False
            else:
                unrelated = []
                unsupported = []
                for basis_id in raw_ids:
                    related = (
                        _evidence_related_to_item(evidence[basis_id], item)
                        if field_name == "evidence_ids"
                        else _claim_related_to_item(known_claims[basis_id], item, evidence)
                    )
                    if not related:
                        unrelated.append(basis_id)
                    basis_record = evidence[basis_id] if field_name == "evidence_ids" else known_claims[basis_id]
                    if not _record_supports_terminal_disposition(
                        basis_record, item_id, state, reason or ""
                    ):
                        unsupported.append(basis_id)
                if unrelated:
                    rec.error(
                        f"inventory item {item_id!r} terminal disposition {field_name} are not related to the exact item: {unrelated!r}",
                        category="incomplete",
                    )
                    record_valid = False
                elif unsupported:
                    rec.error(
                        f"inventory item {item_id!r} terminal disposition {field_name} do not explicitly support its exact state/reason: {unsupported!r}",
                        category="incomplete",
                    )
                    record_valid = False
                else:
                    resolved_basis = True

        if not resolved_basis:
            rec.error(
                f"inventory item {item_id!r} terminal disposition has no resolved frozen policy/claim/evidence basis",
                category="incomplete",
            )
            record_valid = False
        if record_valid and resolved_basis:
            valid_terminal_ids.add(item_id)

    material_evidence_ids = {
        evidence_id
        for claim in claims
        if claim.get("material") is not False
        for evidence_id in claim.get("evidence_ids", [])
        if isinstance(evidence_id, str)
    }
    material_source_paths: dict[str, str] = {}
    for evidence_id in material_evidence_ids:
        receipt = evidence.get(evidence_id)
        if not isinstance(receipt, Mapping) or _evidence_kind(receipt) not in SOURCE_EVIDENCE_KINDS:
            continue
        source = receipt.get("source") if isinstance(receipt.get("source"), dict) else receipt
        source_path, _ = _artifact_reference(source)
        if source_path:
            material_source_paths[evidence_id] = source_path

    for item_id, item, _ in terminal_records:
        item_path = _identifier(item, "path", "file")
        if not item_path:
            continue
        item_kind = (_identifier(item, "kind", "type") or "").lower()
        prefix = "" if item_path == "." else item_path.rstrip("/") + "/"
        for evidence_id, source_path in material_source_paths.items():
            conflicts = source_path == item_path or (
                item_kind == "directory" and (item_path == "." or source_path.startswith(prefix))
            )
            if conflicts:
                rec.error(
                    f"inventory item {item_id!r} is terminally dispositioned but source evidence "
                    f"{evidence_id!r} from {source_path!r} supports a material claim",
                    category="incomplete",
                )
                valid_terminal_ids.discard(item_id)
    if valid_terminal_ids:
        rec.qualify(
            "terminal dispositions leave explicitly bounded non-examined inventory units: "
            f"{sorted(valid_terminal_ids)!r}"
        )
    return valid_terminal_ids


def _reasoned_disposition(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    terminal = value.get("terminal_disposition", value.get("disposition", value))
    if isinstance(terminal, str):
        return bool(terminal.strip() and _identifier(value, "reason", "rationale"))
    if not isinstance(terminal, dict):
        return False
    if terminal.get("terminal") is False:
        return False
    return bool(
        _identifier(terminal, "status", "kind", "disposition", "state")
        and _identifier(terminal, "reason", "rationale", "summary")
    )


def _inventory_anomalies(
    inventory: Mapping[str, Any], sections_doc: Mapping[str, Any], rec: _Recorder
) -> dict[str, int]:
    dispositions: dict[str, Any] = {}
    for field_name in ("dispositions", "anomaly_dispositions", "issue_dispositions"):
        candidate = sections_doc.get(field_name, {})
        if isinstance(candidate, dict):
            dispositions.update(candidate)
        elif field_name in sections_doc:
            rec.error(f"sections.json: {field_name} must be an object")
    total = dispositioned = 0
    for field in ("issues", "omissions"):
        raw = inventory.get(field, [])
        if not isinstance(raw, list):
            rec.error(f"inventory.json: {field} must be an array")
            continue
        for index, anomaly in enumerate(raw):
            total += 1
            key = (
                _identifier(anomaly, "id", "path", "root")
                if isinstance(anomaly, dict)
                else anomaly if isinstance(anomaly, str) else None
            ) or f"{field}:{index}"
            policy_omission = (
                field == "omissions"
                and isinstance(anomaly, dict)
                and bool(_identifier(anomaly, "policy_id"))
                and bool(_identifier(anomaly, "reason", "rationale"))
            )
            disposition = anomaly if (_reasoned_disposition(anomaly) or policy_omission) else dispositions.get(key)
            if _reasoned_disposition(disposition) or policy_omission:
                dispositioned += 1
            else:
                rec.error(
                    f"inventory {field[:-1]} {key!r} lacks a reasoned terminal disposition",
                    category="incomplete",
                )
    return {
        "total_issues_and_omissions": total,
        "reasoned_terminal_dispositions": dispositioned,
    }


def _report_ref(pass_record: Mapping[str, Any]) -> tuple[str | None, str | None]:
    report = pass_record.get("report")
    if isinstance(report, dict):
        return _identifier(report, "path", "file"), _identifier(report, "sha256", "hash")
    return _identifier(pass_record, "report_path", "report_file"), _identifier(
        pass_record, "report_sha256", "report_hash"
    )


def _packet_ref(pass_record: Mapping[str, Any]) -> tuple[str | None, str | None]:
    packet = pass_record.get("packet")
    if isinstance(packet, dict):
        return _identifier(packet, "path", "file"), _identifier(packet, "sha256", "hash")
    return _identifier(pass_record, "packet_path", "packet_file"), _identifier(
        pass_record, "packet_sha256", "packet_hash"
    )


REPORT_HEADINGS = (
    "Receipt",
    "Actual responsibility and reachability",
    "Entry points, lifecycle, and variants",
    "Inputs, processing, outputs, state, and side effects",
    "Dependencies, consumers, and boundary handshakes",
    "Configuration, environment, and trust",
    "Concurrency, failure, recovery, and observability",
    "Tests and authorized observations",
    "Documentation drift, dead paths, duplicate paths, and negative space",
    "Proposed atomic claims",
    "Evidence receipts",
    "Counterevidence, disputes, unknowns, and owner questions",
    "Discovery delta",
    "Confidence vector",
    "Self-audit",
)


def _comment_marker(text: str, name: str) -> str | None:
    match = re.search(rf"(?im)^<!--\s*{re.escape(name)}\s*:\s*(.*?)\s*-->$", text)
    return match.group(1).strip() if match else None


def _validate_examiner_markdown(
    path: Path,
    *,
    artifact_kind: str,
    pass_id: str,
    run_id: str | None,
    snapshot_id: str | None,
    profile: str,
    topology: str,
    universe_id: str | None,
    inventory_id: str | None,
    section_id: str,
    examiner_id: str,
    context_id: str,
    model_identity: str,
    lane: str,
    unit_ids: Sequence[str],
    rec: _Recorder,
    claim_ids: Sequence[str] | None = None,
    claim_disposition_digest: str | None = None,
) -> bool:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        rec.error(f"{artifact_kind} {path.name!r} cannot be read as UTF-8: {exc}")
        return False
    schema_marker = "ARI-REPORT-SCHEMA" if artifact_kind == "report" else "ARI-PACKET-SCHEMA"
    expected_schema = "ari.report.v1" if artifact_kind == "report" else "ari.packet.v1"
    markers = {
        schema_marker: expected_schema,
        "ARI-PASS-ID": pass_id,
        "ARI-RUN-ID": run_id,
        "ARI-SNAPSHOT-ID": snapshot_id,
        "ARI-PROFILE": profile,
        "ARI-TOPOLOGY": topology,
        "ARI-UNIVERSE-ID": universe_id,
        "ARI-INVENTORY-ID": inventory_id,
        "ARI-SECTION-ID": section_id,
        "ARI-EXAMINER-ID": examiner_id,
        "ARI-CONTEXT-ID": context_id,
        "ARI-MODEL-IDENTITY": model_identity,
        "ARI-LANE": lane,
        "ARI-UNIT-IDS": _id_list_json(unit_ids),
        "ARI-UNIT-DIGEST": _id_list_digest(unit_ids),
    }
    if claim_ids is not None:
        markers["ARI-CLAIM-IDS"] = _id_list_json(claim_ids)
    if claim_disposition_digest is not None:
        markers["ARI-CLAIM-DISPOSITION-DIGEST"] = claim_disposition_digest
    valid = True
    for marker, expected in markers.items():
        actual = _comment_marker(text, marker)
        if expected is not None and actual != expected:
            rec.error(f"{artifact_kind} {path.name!r}: marker {marker} is {actual!r}, expected {expected!r}")
            valid = False
    if "{{" in text or "}}" in text:
        rec.error(f"{artifact_kind} {path.name!r} still contains template placeholders")
        valid = False
    visible_text = _visible_markdown(text)
    heading_matches = list(re.finditer(r"(?m)^##\s+(.+?)\s*$", visible_text))
    heading_bodies: dict[str, list[str]] = {}
    for index, match in enumerate(heading_matches):
        end = heading_matches[index + 1].start() if index + 1 < len(heading_matches) else len(visible_text)
        heading_bodies.setdefault(_heading_key(match.group(1)), []).append(
            visible_text[match.end():end].strip()
        )
    headings = set(heading_bodies)
    required = REPORT_HEADINGS if artifact_kind == "report" else (
        "Identity",
        "Ownership and boundaries",
        "Rails",
        "Required examination",
        "Deliverables",
    )
    missing = [_heading_key(value) for value in required if _heading_key(value) not in headings]
    if missing:
        rec.error(f"{artifact_kind} {path.name!r} lacks required sections: {missing}")
        valid = False
    for heading in required:
        key = _heading_key(heading)
        bodies = heading_bodies.get(key, [])
        if len(bodies) > 1:
            rec.error(f"{artifact_kind} {path.name!r} duplicates required section {heading!r}")
            valid = False
        if not bodies:
            continue
        words = re.findall(r"[A-Za-z0-9_.:-]+", bodies[0])
        unique_words = {word.lower() for word in words}
        if len(words) < 8 or len(unique_words) < 4:
            rec.error(
                f"{artifact_kind} {path.name!r} has vacuous required section {heading!r}"
            )
            valid = False
    minimum = 600 if artifact_kind == "report" else 400
    if len(text.strip()) < minimum:
        rec.error(f"{artifact_kind} {path.name!r} is too small to satisfy the sealed artifact contract")
        valid = False
    if artifact_kind == "report" and not re.search(r"ARI-(?:C|D|V|E)-", text):
        rec.error(f"report {path.name!r} contains no claim, disagreement, evidence, or edge IDs")
        valid = False
    return valid


def _pass_check(pass_record: Mapping[str, Any], name: str) -> bool:
    coverage = pass_record.get("coverage")
    if isinstance(coverage, dict) and coverage.get(name) is True:
        return True
    checks = pass_record.get("checks")
    if isinstance(checks, dict) and checks.get(name) is True:
        return True
    return pass_record.get(name) is True or pass_record.get(f"{name}_checked") is True


def _section_passes(
    run_dir: Path,
    sections: Sequence[Mapping[str, Any]],
    claims: Mapping[str, Mapping[str, Any]],
    evidence: Mapping[str, Mapping[str, Any]],
    disagreements: Mapping[str, Mapping[str, Any]],
    unresolved_disagreement_ids: set[str],
    full_profile: bool,
    survey_profile: bool,
    run_id: str | None,
    snapshot_id: str | None,
    profile: str,
    effective_profile: str,
    run_topology: str,
    universe_id: str | None,
    inventory_id: str | None,
    rec: _Recorder,
) -> dict[str, int]:
    total_passes = valid_passes = dual_sections = 0
    anatomy = physiology = contrast = boundary = negative_space = 0
    sections_at_intensity = units_at_intensity = applicable_units = 0
    intensity_rank = {"I0": 0, "I1": 1, "I2": 2, "I3": 3}
    seen_pass_ids: set[str] = set()
    survey_lanes: set[str] = set()
    declared_survey_lanes: set[str] = set()
    required_lanes = (
        set()
        if survey_profile
        else {"anatomy", "physiology", "contrast"}
        if effective_profile in {"deep", "assurance"}
        else {"anatomy", "physiology"}
    )
    profile_floor = "I3" if effective_profile == "assurance" else "I2" if full_profile else "I1"
    if full_profile and not sections:
        rec.error("canon-grade run has no project sections", category="incomplete")
    if survey_profile and not sections:
        rec.error("Survey run has no behavioral sections", category="incomplete")
    for section in sections:
        section_id = str(section["__id__"])
        section_material_claim_ids = {
            claim_id
            for claim_id, claim in claims.items()
            if _identifier(claim, "section_id") == section_id
            and claim.get("material") is not False
        }
        raw_section_units = _list_field(section, ("item_ids", "inventory_items", "owns"))
        section_units = [
            raw if isinstance(raw, str) else _identifier(raw, "id", "item_id") if isinstance(raw, dict) else None
            for raw in raw_section_units
        ]
        section_units = [value for value in section_units if value is not None]
        if len(section_units) != len(set(section_units)):
            rec.error(f"section {section_id!r}: assigned unit IDs contain duplicates", category="incomplete")
        expected_units = set(section_units)
        passes = _list_field(section, ("passes", "examinations"))
        total_passes += len(passes)
        valid_examiners: set[str] = set()
        lane_examiners: dict[str, set[str]] = {name: set() for name in ("anatomy", "physiology", "contrast")}
        lane_contexts: dict[str, set[str]] = {name: set() for name in lane_examiners}
        lane_models: dict[str, set[str]] = {name: set() for name in lane_examiners}
        lane_methods: dict[str, set[str]] = {name: set() for name in lane_examiners}
        lane_units: dict[str, set[str]] = {name: set() for name in lane_examiners}
        lane_unit_mentions: dict[str, int] = {name: 0 for name in lane_examiners}
        lane_intensities: dict[str, list[int]] = {name: [] for name in lane_examiners}
        closure_lane_counts: dict[str, int] = {name: 0 for name in lane_examiners}
        valid_section_passes = 0
        for index, pass_record in enumerate(passes):
            if not isinstance(pass_record, dict):
                rec.error(f"section {section_id!r}: pass {index} must be an object", category="incomplete")
                continue
            pass_id = _identifier(pass_record, "id", "pass_id")
            if not pass_id or not PASS_ID_RE.fullmatch(pass_id):
                rec.error(f"section {section_id!r}: pass {index} has invalid ARI-P-* id")
                pass_id = f"<invalid-pass-{index}>"
            elif pass_id in seen_pass_ids:
                rec.error(f"section {section_id!r}: duplicate pass id {pass_id!r}")
            else:
                seen_pass_ids.add(pass_id)
            examiner = _identifier(pass_record, "examiner_id", "examiner", "agent", "owner")
            context_id = _identifier(pass_record, "context_id", "context_fingerprint")
            model_identity = _identifier(pass_record, "model_identity", "model", "model_id")
            pass_topology = (_identifier(pass_record, "topology") or "").lower()
            independence = pass_record.get("independence", pass_record.get("independent"))
            independent = independence is True or (
                isinstance(independence, str)
                and independence.lower() in {"independent", "independent-context", "isolated", "cross-model"}
            )
            sealed = pass_record.get("sealed") is True or bool(_identifier(pass_record, "sealed_at"))
            sealed_at_raw = _identifier(pass_record, "sealed_at")
            sealed_at_ok = bool(sealed_at_raw and _parse_time(sealed_at_raw) is not None)
            pass_snapshot = _identifier(pass_record, "snapshot_id")
            snapshot_ok = not snapshot_id or pass_snapshot == snapshot_id
            if not snapshot_ok:
                rec.error(
                    f"section {section_id!r}: pass {index} is bound to snapshot {pass_snapshot!r}, "
                    f"not closing snapshot {snapshot_id!r}",
                    category="stale",
                )
            raw_lane = (_identifier(pass_record, "lane", "pass_type", "kind") or "").lower()
            lane = "contrast" if raw_lane in {"contrast", "negative_space", "negative-space"} else raw_lane
            closure_raw = pass_record.get("closure_pass")
            is_closure_pass = closure_raw is True
            if full_profile and not isinstance(closure_raw, bool):
                rec.error(
                    f"section {section_id!r}: pass {index} must explicitly declare closure_pass",
                    category="incomplete",
                )
            if survey_profile and lane in {"anatomy", "physiology"}:
                declared_survey_lanes.add(lane)
            checks = {name: _pass_check(pass_record, name) for name in ("boundary", "negative_space")}
            anatomy += int(lane == "anatomy")
            physiology += int(lane == "physiology")
            contrast += int(lane == "contrast")
            boundary += int(checks["boundary"])
            negative_space += int(checks["negative_space"])
            raw_units = pass_record.get("unit_ids")
            units_ok = isinstance(raw_units, list) and all(isinstance(value, str) and value for value in raw_units)
            assigned_units = list(raw_units) if units_ok else []
            if not units_ok:
                rec.error(f"section {section_id!r}: pass {index} requires unit_ids as a string array", category="incomplete")
            elif len(assigned_units) != len(set(assigned_units)):
                rec.error(f"section {section_id!r}: pass {index} unit_ids contain duplicates", category="incomplete")
                units_ok = False
            elif not set(assigned_units).issubset(expected_units):
                rec.error(f"section {section_id!r}: pass {index} claims units outside its section assignment", category="incomplete")
                units_ok = False
            recorded_unit_digest = _identifier(pass_record, "unit_digest", "unit_ids_sha256")
            expected_unit_digest = _id_list_digest(assigned_units)
            if recorded_unit_digest != expected_unit_digest:
                rec.error(f"section {section_id!r}: pass {index} unit_digest does not bind unit_ids", category="incomplete")
                units_ok = False
            intensity = (_identifier(pass_record, "intensity") or "I0").upper()
            intensity_value = intensity_rank.get(intensity, -1)
            if intensity_value < 0:
                rec.error(f"section {section_id!r}: pass {index} has invalid intensity {intensity!r}")
            method_family = _identifier(pass_record, "method_family", "method") or ""
            requires_conclusions = full_profile and is_closure_pass
            raw_dispositions = pass_record.get("claim_dispositions")
            dispositions = (
                list(raw_dispositions)
                if isinstance(raw_dispositions, list)
                and all(isinstance(value, Mapping) for value in raw_dispositions)
                else []
            )
            conclusions_ok = True
            if requires_conclusions and len(dispositions) != (
                len(raw_dispositions) if isinstance(raw_dispositions, list) else -1
            ):
                rec.error(
                    f"section {section_id!r}: pass {index} claim_dispositions must be an object array",
                    category="incomplete",
                )
                conclusions_ok = False
            disposition_claim_ids = [
                _identifier(value, "claim_id") or "" for value in dispositions
            ]
            if requires_conclusions and (
                set(disposition_claim_ids) != section_material_claim_ids
                or len(disposition_claim_ids) != len(section_material_claim_ids)
            ):
                rec.error(
                    f"section {section_id!r}: pass {index} must independently dispose every section material claim exactly once",
                    category="incomplete",
                )
                conclusions_ok = False
            disposition_digest = _claim_disposition_digest(dispositions)
            if requires_conclusions and _identifier(
                pass_record, "claim_disposition_digest"
            ) != disposition_digest:
                rec.error(
                    f"section {section_id!r}: pass {index} claim_disposition_digest does not bind its conclusions",
                    category="incomplete",
                )
                conclusions_ok = False
            for disposition in (dispositions if requires_conclusions else []):
                claim_id = _identifier(disposition, "claim_id") or ""
                disposition_state = (
                    _identifier(disposition, "state", "disposition") or ""
                ).upper()
                evidence_ids = _reference_values(disposition, (), ("evidence_ids",))
                disagreement_values = _reference_values(
                    disposition, (), ("disagreement_ids",)
                )
                disagreement_refs = set(disagreement_values)
                claim = claims.get(claim_id)
                if (
                    not evidence_ids
                    or len(evidence_ids) != len(set(evidence_ids))
                    or claim is None
                ):
                    rec.error(
                        f"section {section_id!r}: pass {index} claim {claim_id!r} lacks exact evidence custody",
                        category="incomplete",
                    )
                    conclusions_ok = False
                    continue
                if len(disagreement_values) != len(disagreement_refs):
                    rec.error(
                        f"section {section_id!r}: pass {index} claim {claim_id!r} has duplicate disagreement custody",
                        category="incomplete",
                    )
                    conclusions_ok = False
                claim_evidence_ids = set(
                    _reference_values(claim, (), ("evidence_ids",))
                )
                claim_examiners = set(
                    _reference_values(claim, (), ("examiner_ids",))
                )
                if examiner not in claim_examiners:
                    rec.error(
                        f"section {section_id!r}: pass {index} examiner is absent from claim {claim_id!r} examiner_ids",
                        category="incomplete",
                    )
                    conclusions_ok = False
                for evidence_id in evidence_ids:
                    receipt = evidence.get(evidence_id)
                    if (
                        evidence_id not in claim_evidence_ids
                        or receipt is None
                        or receipt.get("__valid__") is not True
                        or claim_id not in _reference_values(receipt, (), ("claim_ids",))
                        or _identifier(receipt, "examiner_id", "examiner") != examiner
                    ):
                        rec.error(
                            f"section {section_id!r}: pass {index} evidence {evidence_id!r} is not current reciprocal custody by its examiner for claim {claim_id!r}",
                            category="incomplete",
                        )
                        conclusions_ok = False
                claim_state = (
                    _identifier(claim, "state", "status") or ""
                ).lower()
                if disposition_state == "ACCEPTED":
                    if (
                        claim.get("__gate_valid__") is not True
                        or claim_state in {"unknown", "disputed", "stale"}
                        or disagreement_refs
                    ):
                        rec.error(
                            f"section {section_id!r}: pass {index} cannot ACCEPT claim {claim_id!r} in its current state",
                            category="incomplete",
                        )
                        conclusions_ok = False
                elif disposition_state == "DISPUTED":
                    claim_disagreement_id = _identifier(
                        claim, "disagreement_id", "dispute_id"
                    )
                    disagreement_record = disagreements.get(
                        claim_disagreement_id or ""
                    )
                    competing_claims = (
                        set(
                            _reference_values(
                                disagreement_record,
                                ("claim_id",),
                                ("claim_ids", "competing_claim_ids"),
                            )
                        )
                        if isinstance(disagreement_record, Mapping)
                        else set()
                    )
                    competing_evidence = (
                        set(
                            _reference_values(
                                disagreement_record,
                                ("evidence_id",),
                                ("evidence_ids", "competing_evidence_ids"),
                            )
                        )
                        if isinstance(disagreement_record, Mapping)
                        else set()
                    )
                    if (
                        claim_state not in {"unknown", "disputed"}
                        or not claim_disagreement_id
                        or disagreement_refs != {claim_disagreement_id}
                        or claim_disagreement_id not in unresolved_disagreement_ids
                        or claim_id not in competing_claims
                        or not set(evidence_ids).issubset(competing_evidence)
                    ):
                        rec.error(
                            f"section {section_id!r}: pass {index} DISPUTED claim {claim_id!r} lacks current disagreement custody",
                            category="incomplete",
                        )
                        conclusions_ok = False
                else:
                    rec.error(
                        f"section {section_id!r}: pass {index} has unsupported claim disposition {disposition_state!r}",
                        category="incomplete",
                    )
                    conclusions_ok = False
            report_path, report_hash = _report_ref(pass_record)
            report_ok = False
            if not report_path or not report_hash:
                rec.error(
                    f"section {section_id!r}: pass {index} lacks a sealed report path and sha256",
                    category="incomplete",
                )
            elif not SHA256_RE.fullmatch(report_hash):
                rec.error(f"section {section_id!r}: pass {index} has invalid report sha256")
            else:
                path = _safe_relative(run_dir, report_path, f"section {section_id!r} report", rec)
                permitted_roots = ((run_dir / "reports").resolve(),)
                if path is not None:
                    if not any(_is_within(path, permitted_root) for permitted_root in permitted_roots):
                        rec.error(
                            f"section {section_id!r}: report is outside reports/: {report_path!r}"
                        )
                    else:
                        if not path.is_file():
                            rec.error(f"section {section_id!r}: report file is missing: {report_path!r}")
                        elif _sha256_file(path) != report_hash:
                            rec.error(f"section {section_id!r}: report sha256 mismatch: {report_path!r}")
                        else:
                            report_ok = _validate_examiner_markdown(
                                path,
                                artifact_kind="report",
                                pass_id=pass_id,
                                run_id=run_id,
                                snapshot_id=snapshot_id,
                                profile=profile,
                                topology=run_topology,
                                universe_id=universe_id,
                                inventory_id=inventory_id,
                                section_id=section_id,
                                examiner_id=examiner or "",
                                context_id=context_id or "",
                                model_identity=model_identity or "",
                                lane=lane,
                                unit_ids=assigned_units,
                                rec=rec,
                                claim_ids=(disposition_claim_ids if requires_conclusions else None),
                                claim_disposition_digest=(
                                    disposition_digest if requires_conclusions else None
                                ),
                            )
            packet_path, packet_hash = _packet_ref(pass_record)
            packet_ok = False
            if not packet_path or not packet_hash or not SHA256_RE.fullmatch(packet_hash):
                rec.error(
                    f"section {section_id!r}: pass {index} lacks a sealed packet path and sha256",
                    category="incomplete",
                )
            else:
                packet_file = _safe_relative(run_dir, packet_path, f"section {section_id!r} packet", rec)
                if packet_file is not None:
                    if not _is_within(packet_file, (run_dir / "packets").resolve()):
                        rec.error(f"section {section_id!r}: packet is outside packets/: {packet_path!r}")
                    elif not packet_file.is_file():
                        rec.error(f"section {section_id!r}: packet file is missing: {packet_path!r}")
                    elif _sha256_file(packet_file) != packet_hash:
                        rec.error(f"section {section_id!r}: packet sha256 mismatch: {packet_path!r}")
                    else:
                        packet_ok = _validate_examiner_markdown(
                            packet_file,
                            artifact_kind="packet",
                            pass_id=pass_id,
                            run_id=run_id,
                            snapshot_id=snapshot_id,
                            profile=profile,
                            topology=run_topology,
                            universe_id=universe_id,
                            inventory_id=inventory_id,
                            section_id=section_id,
                            examiner_id=examiner or "",
                            context_id=context_id or "",
                            model_identity=model_identity or "",
                            lane=lane,
                            unit_ids=assigned_units,
                            rec=rec,
                        )
            historical_discovery_pass = full_profile and not is_closure_pass
            lane_ok = (
                lane in {"anatomy", "physiology"}
                if survey_profile
                else lane in {"anatomy", "physiology", "contrast"}
                if historical_discovery_pass
                else lane in required_lanes
            )
            pass_floor = "I1" if historical_discovery_pass else profile_floor
            valid = bool(
                examiner
                and context_id
                and model_identity
                and pass_topology == run_topology
                and (independent or not full_profile)
                and sealed
                and sealed_at_ok
                and snapshot_ok
                and lane_ok
                and checks["boundary"]
                and checks["negative_space"]
                and units_ok
                and assigned_units
                and intensity_value >= intensity_rank[pass_floor]
                and report_ok
                and packet_ok
                and (conclusions_ok or not requires_conclusions)
            )
            if valid and (not full_profile or is_closure_pass):
                valid_passes += 1
                valid_section_passes += 1
                valid_examiners.add(examiner)
                lane_examiners[lane].add(examiner)
                lane_contexts[lane].add(context_id)
                lane_models[lane].add(model_identity)
                if method_family:
                    lane_methods[lane].add(method_family)
                lane_units[lane].update(assigned_units)
                lane_unit_mentions[lane] += len(assigned_units)
                lane_intensities[lane].append(intensity_value)
                if full_profile:
                    closure_lane_counts[lane] += 1
                if survey_profile:
                    survey_lanes.add(lane)
            elif valid and full_profile and not is_closure_pass:
                # Preserved discovery/history pass: valid custody, but it is
                # not allowed to count toward closing overlap.
                pass
            elif full_profile or survey_profile:
                absent = []
                if not examiner:
                    absent.append("examiner")
                if not context_id:
                    absent.append("context_id")
                if not model_identity:
                    absent.append("model_identity")
                if pass_topology != run_topology:
                    absent.append("run topology binding")
                if full_profile and not independent:
                    absent.append("independent=true")
                if not sealed:
                    absent.append("sealed=true")
                if not sealed_at_ok:
                    absent.append("RFC3339 sealed_at")
                if not snapshot_ok:
                    absent.append("closing snapshot binding")
                if not lane_ok:
                    absent.append("profile-required lane")
                absent.extend(name for name in ("boundary", "negative_space") if not checks[name])
                if not units_ok or not assigned_units:
                    absent.append("exact assigned unit custody")
                if intensity_value < intensity_rank[pass_floor]:
                    absent.append(f"minimum {pass_floor} intensity")
                if not report_ok:
                    absent.append("current report custody")
                if not packet_ok:
                    absent.append("current packet custody")
                if requires_conclusions and not conclusions_ok:
                    absent.append("independent material-claim dispositions")
                rec.error(
                    f"section {section_id!r}: pass {index} does not meet the selected-profile pass contract "
                    f"({', '.join(absent)})",
                    category="incomplete",
                )
        if full_profile:
            for required_lane in sorted(required_lanes):
                if closure_lane_counts[required_lane] != 1:
                    rec.error(
                        f"section {section_id!r}: required lane {required_lane!r} must have exactly one unambiguous closure_pass",
                        category="incomplete",
                    )
        if survey_profile and len(passes) != 1:
            rec.error(
                f"section {section_id!r} must record exactly one Survey pass; found {len(passes)}",
                category="incomplete",
            )
        if survey_profile and valid_section_passes != 1:
            rec.error(
                f"section {section_id!r} needs one sealed Survey anatomy-or-physiology pass",
                category="incomplete",
            )
        active_lanes = ({next(iter(survey_lanes))} if survey_profile and survey_lanes else set()) or required_lanes
        lane_pairs = [
            (left, right)
            for left in sorted(active_lanes)
            for right in sorted(active_lanes)
            if left < right
        ]
        has_distinct_lanes = all(
            lane_examiners[left]
            and lane_examiners[right]
            and lane_examiners[left].isdisjoint(lane_examiners[right])
            for left, right in lane_pairs
        )
        has_distinct_contexts = all(
            lane_contexts[left]
            and lane_contexts[right]
            and lane_contexts[left].isdisjoint(lane_contexts[right])
            for left, right in lane_pairs
        )
        requires_distinct_models = run_topology in {"cross-model", "cross-model-cross-method"}
        model_pairs = lane_pairs if effective_profile == "assurance" else [
            pair for pair in lane_pairs if set(pair) == {"anatomy", "physiology"}
        ]
        has_distinct_models = all(
            lane_models[left]
            and lane_models[right]
            and lane_models[left].isdisjoint(lane_models[right])
            for left, right in model_pairs
        )
        methods_distinct = True
        if run_topology == "cross-model-cross-method":
            methods_distinct = all(
                lane_methods[left]
                and lane_methods[right]
                and lane_methods[left].isdisjoint(lane_methods[right])
                for left, right in lane_pairs
            )
            if not methods_distinct:
                rec.error(
                    f"section {section_id!r}: cross-model-cross-method topology requires non-empty distinct method_family values across every required lane",
                    category="incomplete",
                )
        topology_independence = has_distinct_lanes and has_distinct_contexts and (
            has_distinct_models or not requires_distinct_models
        ) and methods_distinct
        item_count = len(expected_units)
        applicable_units += item_count
        declared_intensity = (_identifier(section, "required_intensity", "intensity") or profile_floor).upper()
        declared_rank = intensity_rank.get(declared_intensity)
        if declared_rank is None:
            rec.error(f"section {section_id!r}: invalid required intensity {declared_intensity!r}")
            declared_rank = 99
        if declared_rank < intensity_rank[profile_floor]:
            rec.error(
                f"section {section_id!r}: required intensity {declared_intensity} downgrades {effective_profile} floor {profile_floor}",
                category="incomplete",
            )
        required_rank = max(declared_rank, intensity_rank[profile_floor])
        required_intensity = next((name for name, rank in intensity_rank.items() if rank == required_rank), "I3+")
        coverage_lanes = ({next(iter(survey_lanes))} if survey_profile and len(survey_lanes) == 1 else required_lanes)
        exact_lane_coverage = bool(coverage_lanes) and all(
            lane_units[lane] == expected_units and lane_unit_mentions[lane] == len(expected_units)
            for lane in coverage_lanes
        )
        for lane in sorted(coverage_lanes):
            if lane_units[lane] != expected_units or lane_unit_mentions[lane] != len(expected_units):
                rec.error(
                    f"section {section_id!r}: {lane} lane does not exactly cover assigned units",
                    category="incomplete",
                )
        intensity_ok = all(
            lane_intensities[lane] and min(lane_intensities[lane]) >= required_rank
            for lane in coverage_lanes
        )
        if exact_lane_coverage and intensity_ok and (topology_independence or not full_profile):
            sections_at_intensity += 1
            units_at_intensity += item_count
        elif full_profile:
            rec.error(
                f"section {section_id!r} does not meet required inspection intensity {required_intensity}",
                category="incomplete",
            )
        elif survey_profile:
            rec.error(
                f"section {section_id!r} does not meet Survey inspection intensity I1",
                category="incomplete",
            )
        if len(valid_examiners) >= 2 and lane_examiners["anatomy"] and lane_examiners["physiology"] and topology_independence:
            dual_sections += 1
        elif full_profile:
            rec.error(
                f"section {section_id!r} needs sealed anatomy and physiology passes by distinct independent examiners",
                category="incomplete",
            )
        if effective_profile in {"deep", "assurance"} and not lane_examiners["contrast"]:
            rec.error(
                f"section {section_id!r} needs a distinct sealed contrast/negative-space lane for {effective_profile}",
                category="incomplete",
            )
    if survey_profile and len(declared_survey_lanes) > 1:
        rec.error(
            "Survey must use one anatomy-or-physiology lane consistently across all behavioral sections",
            category="incomplete",
        )
    return {
        "total_sections": len(sections),
        "total_passes": total_passes,
        "canon_grade_passes": valid_passes,
        "sections_with_two_distinct_canon_grade_examiners": dual_sections,
        "passes_checking_anatomy": anatomy,
        "passes_checking_physiology": physiology,
        "passes_checking_contrast": contrast,
        "passes_checking_boundary": boundary,
        "passes_checking_negative_space": negative_space,
        "sections_at_required_intensity": sections_at_intensity,
        "applicable_units": applicable_units,
        "units_at_required_intensity": units_at_intensity,
    }


def _edge_endpoint_ids(edge: Mapping[str, Any]) -> tuple[str | None, str | None]:
    source = edge.get(
        "from",
        edge.get("source", edge.get("source_section_id", edge.get("source_unit_id"))),
    )
    target = edge.get(
        "to",
        edge.get(
            "target",
            edge.get("destination", edge.get("destination_section_id", edge.get("destination_unit_id"))),
        ),
    )
    if isinstance(source, dict):
        source = _identifier(source, "id", "section_id", "item_id", "path")
    if isinstance(target, dict):
        target = _identifier(target, "id", "section_id", "item_id", "path")
    return (source.strip() if isinstance(source, str) and source.strip() else None,
            target.strip() if isinstance(target, str) and target.strip() else None)


def _edge_reconciled(edge: Mapping[str, Any], source: str | None, target: str | None) -> bool:
    reconciliation = edge.get("reconciliation", edge.get("endpoint_checks"))
    if isinstance(reconciliation, dict):
        source_ok = reconciliation.get("from") is True or reconciliation.get("source") is True
        target_ok = reconciliation.get("to") is True or reconciliation.get("target") is True
        if source_ok and target_ok:
            return True
    by = edge.get("reconciled_by", edge.get("confirmed_by", []))
    if isinstance(by, list) and by and source and target:
        normalized = {
            entry if isinstance(entry, str) else _identifier(entry, "id", "endpoint")
            for entry in by
        }
        return source in normalized and target in normalized
    producer = edge.get("producer_reconciliation", edge.get("producer"))
    consumer = edge.get("consumer_reconciliation", edge.get("consumer"))
    if isinstance(producer, dict) and isinstance(consumer, dict):
        producer_state = (_identifier(producer, "state", "status") or "").upper()
        consumer_state = (_identifier(consumer, "state", "status") or "").upper()
        producer_receipts = _list_field(producer, ("evidence_ids", "receipt_ids"))
        consumer_receipts = _list_field(consumer, ("evidence_ids", "receipt_ids"))
        producer_claims = _list_field(producer, ("claim_ids",))
        consumer_claims = _list_field(consumer, ("claim_ids",))
        if (
            producer_state in {"RECONCILED", "CONFIRMED", "ACCEPTED"}
            and consumer_state in {"RECONCILED", "CONFIRMED", "ACCEPTED"}
            and producer_receipts
            and consumer_receipts
            and producer_claims
            and consumer_claims
            and set(producer_receipts).isdisjoint(set(consumer_receipts))
        ):
            return True
    producer_state = (_identifier(edge, "producer_state", "source_state") or "").upper()
    consumer_state = (_identifier(edge, "consumer_state", "destination_state") or "").upper()
    if producer_state in {"RECONCILED", "CONFIRMED"} and consumer_state in {"RECONCILED", "CONFIRMED"}:
        producer_receipts = _list_field(edge, ("producer_evidence_ids", "source_evidence_ids"))
        consumer_receipts = _list_field(edge, ("consumer_evidence_ids", "destination_evidence_ids"))
        producer_claims = _list_field(edge, ("producer_claim_ids", "source_claim_ids"))
        consumer_claims = _list_field(edge, ("consumer_claim_ids", "destination_claim_ids"))
        return bool(
            producer_receipts
            and consumer_receipts
            and producer_claims
            and consumer_claims
            and set(producer_receipts).isdisjoint(set(consumer_receipts))
        )
    return False


def _section_boundary_refs(
    sections: Sequence[Mapping[str, Any]], full_profile: bool, rec: _Recorder
) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    inbound: dict[str, set[str]] = {}
    outbound: dict[str, set[str]] = {}
    for section in sections:
        section_id = str(section["__id__"])
        boundary = section.get("boundary")
        if not isinstance(boundary, dict):
            if full_profile:
                rec.error(f"section {section_id!r}: boundary must be an object", category="incomplete")
            boundary = {}
        for direction, aliases, destination in (
            ("inputs", ("inputs", "inbound", "inbound_edges", "input_edges"), inbound),
            ("outputs", ("outputs", "outbound", "outbound_edges", "output_edges"), outbound),
        ):
            found = False
            values: list[str] = []
            for alias in aliases:
                if alias not in boundary and alias not in section:
                    continue
                found = True
                raw = boundary.get(alias, section.get(alias))
                if not isinstance(raw, list) or not all(isinstance(item, str) and item for item in raw):
                    rec.error(f"section {section_id!r}: boundary {direction} must be an array of edge ids")
                    continue
                values.extend(raw)
            if full_profile and not found:
                rec.error(f"section {section_id!r}: boundary {direction} is not explicitly recorded", category="incomplete")
            if len(values) != len(set(values)):
                rec.error(f"section {section_id!r}: boundary {direction} contains duplicate edge ids")
            destination[section_id] = set(values)
    return inbound, outbound


def _item_owner_map(
    sections_doc: Mapping[str, Any], sections: Sequence[Mapping[str, Any]]
) -> dict[str, str]:
    owners: dict[str, set[str]] = {}
    ownership = sections_doc.get("ownership")
    if isinstance(ownership, dict):
        for item_id, raw_owner in ownership.items():
            owner = raw_owner if isinstance(raw_owner, str) else _identifier(raw_owner, "section_id", "owner") if isinstance(raw_owner, dict) else None
            if owner:
                owners.setdefault(str(item_id), set()).add(owner)
    for section in sections:
        section_id = str(section["__id__"])
        for item in _list_field(section, ("inventory_items", "item_ids", "owns")):
            item_id = item if isinstance(item, str) else _identifier(item, "id", "item_id") if isinstance(item, dict) else None
            if item_id:
                owners.setdefault(item_id, set()).add(section_id)
    return {item_id: next(iter(values)) for item_id, values in owners.items() if len(values) == 1}


def _edge_side_refs(edge: Mapping[str, Any], side: str, kind: str) -> list[str]:
    values: list[str] = []
    endpoint = edge.get(side)
    if not isinstance(endpoint, dict):
        endpoint = edge.get(f"{side}_reconciliation")
    if isinstance(endpoint, dict):
        aliases = ("evidence_ids", "receipt_ids") if kind == "evidence" else ("claim_ids",)
        values.extend(_list_field(endpoint, aliases))
    plural = f"{side}_{'evidence' if kind == 'evidence' else 'claim'}_ids"
    singular = f"{side}_{'evidence' if kind == 'evidence' else 'claim'}_id"
    values.extend(_reference_values(edge, (singular,), (plural,)))
    return values


def _edge_has_independent_custody(
    edge: Mapping[str, Any], evidence: Mapping[str, Mapping[str, Any]]
) -> bool:
    producer_ids = _edge_side_refs(edge, "producer", "evidence")
    consumer_ids = _edge_side_refs(edge, "consumer", "evidence")
    producer_claims = _edge_side_refs(edge, "producer", "claim")
    consumer_claims = _edge_side_refs(edge, "consumer", "claim")
    if not producer_ids or not consumer_ids or not producer_claims or not consumer_claims:
        return False
    if not set(producer_ids).isdisjoint(consumer_ids):
        return False
    producer_receipts = [evidence.get(item) for item in producer_ids]
    consumer_receipts = [evidence.get(item) for item in consumer_ids]
    if any(item is None or item.get("__valid__") is not True for item in producer_receipts + consumer_receipts):
        return False
    producer_examiners = {_identifier(item, "examiner_id", "examiner") for item in producer_receipts if item}
    consumer_examiners = {_identifier(item, "examiner_id", "examiner") for item in consumer_receipts if item}
    producer_keys = {_receipt_custody_key(item) for item in producer_receipts if item}
    consumer_keys = {_receipt_custody_key(item) for item in consumer_receipts if item}
    producer_examiners.discard(None)
    consumer_examiners.discard(None)
    producer_keys.discard(None)
    consumer_keys.discard(None)
    return bool(
        producer_examiners
        and consumer_examiners
        and len(producer_examiners | consumer_examiners) >= 2
        and producer_keys
        and consumer_keys
        and not (producer_keys & consumer_keys)
    )


def _endpoint_ids(record: Mapping[str, Any]) -> set[str]:
    values = set(
        _reference_values(
            record,
            ("endpoint_id",),
            ("endpoint_ids", "represented_endpoint_ids"),
        )
    )
    subject = record.get("subject_identity")
    if isinstance(subject, Mapping):
        values.update(
            _reference_values(
                subject,
                ("endpoint_id",),
                ("endpoint_ids", "represented_endpoint_ids"),
            )
        )
    return values


def _edge_has_endpoint_bindings(
    edge: Mapping[str, Any],
    source: str,
    target: str,
    claims: Mapping[str, Mapping[str, Any]],
    evidence: Mapping[str, Mapping[str, Any]],
    section_ids: set[str],
    item_owners: Mapping[str, str],
    items_by_id: Mapping[str, Mapping[str, Any]],
) -> bool:
    def claim_binds(claim: Mapping[str, Any], endpoint: str) -> bool:
        if endpoint.startswith("EXTERNAL:"):
            return endpoint in _endpoint_ids(claim)
        if endpoint in section_ids:
            return _identifier(claim, "section_id") == endpoint
        item = items_by_id.get(endpoint)
        if item is None:
            return False
        return endpoint in _reference_values(
            claim, ("item_id", "unit_id"), ("item_ids", "unit_ids")
        ) and _claim_related_to_item(claim, item, evidence)

    def receipt_binds(
        receipt: Mapping[str, Any], endpoint: str, side_claim_ids: set[str]
    ) -> bool:
        receipt_claim_ids = set(_reference_values(receipt, (), ("claim_ids",)))
        if not receipt_claim_ids.intersection(side_claim_ids):
            return False
        if endpoint.startswith("EXTERNAL:"):
            kind = _evidence_kind(receipt)
            execution_scope = (
                _identifier(receipt, "execution_scope", "observation_scope") or ""
            ).lower()
            return endpoint in _endpoint_ids(receipt) and (
                kind in ATTESTATION_EVIDENCE_KINDS or execution_scope == "live"
            )
        if endpoint in section_ids:
            return any(
                owner == endpoint
                and item_id in items_by_id
                and _evidence_related_to_item(receipt, items_by_id[item_id])
                for item_id, owner in item_owners.items()
            )
        item = items_by_id.get(endpoint)
        return item is not None and _evidence_related_to_item(receipt, item)

    for side, endpoint in (("producer", source), ("consumer", target)):
        claim_ids = _edge_side_refs(edge, side, "claim")
        evidence_ids = _edge_side_refs(edge, side, "evidence")
        if not claim_ids or not evidence_ids:
            return False
        if any(
            claim_id not in claims or not claim_binds(claims[claim_id], endpoint)
            for claim_id in claim_ids
        ):
            return False
        side_claim_ids = set(claim_ids)
        if any(
            evidence_id not in evidence
            or evidence[evidence_id].get("__valid__") is not True
            or not receipt_binds(evidence[evidence_id], endpoint, side_claim_ids)
            for evidence_id in evidence_ids
        ):
            return False
    return True


def _edges(
    records: Sequence[Mapping[str, Any]],
    disagreement_ids: set[str],
    unresolved_disagreement_ids: set[str],
    sections: Sequence[Mapping[str, Any]],
    sections_doc: Mapping[str, Any],
    inventory_items: Sequence[Mapping[str, Any]],
    claims: Mapping[str, Mapping[str, Any]],
    evidence: Mapping[str, Mapping[str, Any]],
    snapshot_id: str | None,
    full_profile: bool,
    rec: _Recorder,
) -> dict[str, int]:
    seen: set[str] = set()
    reconciled = discrepancy = incomplete = 0
    section_ids = {str(section["__id__"]) for section in sections}
    items_by_id = {str(item["__id__"]): item for item in inventory_items}
    inventory_ids = set(items_by_id)
    known_endpoints = section_ids | inventory_ids
    item_owners = _item_owner_map(sections_doc, sections)
    inbound, outbound = _section_boundary_refs(sections, full_profile, rec)
    declared_edge_ids = {
        edge_id
        for edge in records
        if (edge_id := _identifier(edge, "id", "edge_id")) is not None
    }
    for section_id in sorted(section_ids):
        refs = inbound.get(section_id, set()) | outbound.get(section_id, set())
        for edge_id in sorted(refs - declared_edge_ids):
            rec.error(f"section {section_id!r}: boundary names unknown edge {edge_id!r}")
    for index, edge in enumerate(records):
        edge_id = _identifier(edge, "id", "edge_id")
        label = edge_id or f"line {edge.get('__line__', index + 1)}"
        if not edge_id or not EDGE_ID_RE.fullmatch(edge_id):
            rec.error(f"edges.jsonl: {label} has an invalid ARI-E-* edge id")
        elif edge_id in seen:
            rec.error(f"edges.jsonl: duplicate edge id {edge_id!r}")
        else:
            seen.add(edge_id)
        source, target = _edge_endpoint_ids(edge)
        if not source or not target:
            rec.error(f"edge {label!r} requires from/source and to/target endpoints")
        else:
            for role, endpoint in (("source", source), ("destination", target)):
                external = endpoint.startswith("EXTERNAL:") and len(endpoint) > len("EXTERNAL:")
                if endpoint not in known_endpoints and not external:
                    rec.error(f"edge {label!r} has unknown {role} endpoint {endpoint!r}")
            if source.startswith("EXTERNAL:") and target.startswith("EXTERNAL:"):
                rec.error(f"edge {label!r} has no endpoint in the represented project")

        applicability = (_identifier(edge, "applicability") or "").upper()
        if applicability not in APPLICABILITY_STATES:
            rec.error(f"edge {label!r} has invalid or missing applicability")
        elif applicability == "UNCERTAIN":
            rec.qualify(f"edge applicability remains uncertain: {label}")
        edge_snapshot = _identifier(edge, "snapshot_id")
        if snapshot_id and edge_snapshot != snapshot_id:
            rec.error(
                f"edge {label!r} snapshot_id {edge_snapshot!r} does not match closing snapshot {snapshot_id!r}",
                category="stale",
            )
        if full_profile:
            if not _identifier(edge, "type", "edge_type", "kind"):
                rec.error(f"edge {label!r} has no type", category="incomplete")
            conditions = edge.get("conditions")
            if not isinstance(conditions, list) or not all(isinstance(item, str) for item in conditions):
                rec.error(f"edge {label!r} conditions must be an array of strings", category="incomplete")
            elif applicability == "CONDITIONAL" and not conditions:
                rec.error(f"edge {label!r} CONDITIONAL applicability requires conditions", category="incomplete")
            if not _identifier(edge, "contract_summary", "contract", "summary"):
                rec.error(f"edge {label!r} has no contract summary", category="incomplete")

        if edge_id and source and target:
            source_owner = source if source in section_ids else item_owners.get(source)
            target_owner = target if target in section_ids else item_owners.get(target)
            if source_owner and edge_id not in outbound.get(source_owner, set()):
                rec.error(
                    f"edge {label!r} is not registered in source section {source_owner!r} outputs",
                    category="incomplete",
                )
            if target_owner and edge_id not in inbound.get(target_owner, set()):
                rec.error(
                    f"edge {label!r} is not registered in destination section {target_owner!r} inputs",
                    category="incomplete",
                )
            if not source_owner and not target_owner and not (
                (source and source.startswith("EXTERNAL:")) or (target and target.startswith("EXTERNAL:"))
            ):
                rec.error(f"edge {label!r} cannot be assigned to a section boundary", category="incomplete")
        disagreement_id = _identifier(edge, "disagreement_id", "discrepancy_id")
        final_state = (_identifier(edge, "state", "final_state") or "").upper()
        if final_state == "STALE":
            rec.error(f"edge {label!r} is explicitly stale", category="stale")
        elif final_state not in {"RECONCILED", "UNKNOWN", "DISPUTED"}:
            rec.error(f"edge {label!r} has unsupported or missing state {final_state!r}")
            incomplete += 1
        elif final_state in {"UNKNOWN", "DISPUTED"}:
            if not disagreement_id or disagreement_id not in disagreement_ids:
                rec.error(f"edge {label!r} links unknown discrepancy {disagreement_id!r}")
                incomplete += 1
            elif disagreement_id not in unresolved_disagreement_ids:
                rec.error(f"edge {label!r} links a resolved discrepancy {disagreement_id!r}")
                incomplete += 1
            else:
                discrepancy += 1
        elif disagreement_id:
            incomplete += 1
            rec.error(f"edge {label!r} is RECONCILED but still links discrepancy {disagreement_id!r}")
        elif _edge_reconciled(edge, source, target) and _edge_has_independent_custody(edge, evidence):
            if source and target and not _edge_has_endpoint_bindings(
                edge,
                source,
                target,
                claims,
                evidence,
                section_ids,
                item_owners,
                items_by_id,
            ):
                incomplete += 1
                rec.error(
                    f"edge {label!r} is marked RECONCILED without claim/evidence custody bound to both exact endpoints; use UNKNOWN or DISPUTED",
                    category="incomplete",
                )
            else:
                reconciled += 1
        else:
            incomplete += 1
            rec.error(
                f"edge {label!r} is neither reconciled from both endpoints nor linked to a discrepancy",
                category="incomplete",
            )
    return {
        "total": len(records),
        "reconciled_from_both_endpoints": reconciled,
        "linked_to_discrepancy": discrepancy,
        "unreconciled": incomplete,
    }


def _artifact_reference(value: Mapping[str, Any]) -> tuple[str | None, str | None]:
    return _identifier(value, "path", "file", "artifact_path"), _identifier(
        value, "sha256", "hash", "artifact_sha256"
    )


def _validate_run_artifact(
    run_dir: Path,
    value: Mapping[str, Any],
    label: str,
    rec: _Recorder,
) -> bool:
    path_raw, expected = _artifact_reference(value)
    if not path_raw or not expected:
        rec.error(f"{label}: artifact reference requires path and sha256")
        return False
    if not SHA256_RE.fullmatch(expected):
        rec.error(f"{label}: invalid artifact sha256")
        return False
    path = _safe_relative(run_dir, path_raw, label, rec)
    if path is None:
        return False
    if not path.is_file():
        rec.error(f"{label}: artifact is missing: {path_raw!r}")
        return False
    try:
        actual = _sha256_file(path)
    except OSError as exc:
        rec.error(f"{label}: cannot hash artifact {path_raw!r}: {exc}")
        return False
    if actual != expected:
        rec.error(f"{label}: artifact sha256 mismatch for {path_raw!r}")
        return False
    return True


def _evidence_artifact_refs(receipt: Mapping[str, Any]) -> list[dict[str, Any]]:
    refs: list[dict[str, Any]] = []
    raw_artifacts = receipt.get("artifacts", [])
    if isinstance(raw_artifacts, dict):
        raw_artifacts = [raw_artifacts]
    if isinstance(raw_artifacts, list):
        refs.extend(item for item in raw_artifacts if isinstance(item, dict))
    for name in ("stdout", "stderr", "output", "trace", "redacted_artifact"):
        value = receipt.get(name)
        if isinstance(value, dict):
            refs.append(value)
        else:
            path = _identifier(receipt, f"{name}_path", f"{name}_file")
            digest = _identifier(receipt, f"{name}_sha256", f"{name}_hash")
            if path or digest:
                refs.append({"path": path, "sha256": digest})
    return refs


def _evidence_kind(record: Mapping[str, Any]) -> str:
    return (_identifier(record, "kind", "type") or "").lower().replace("-", "_")


def _receipt_method_family(receipt: Mapping[str, Any]) -> str:
    kind = _evidence_kind(receipt)
    if kind in SOURCE_EVIDENCE_KINDS:
        return "static"
    if kind in ATTESTATION_EVIDENCE_KINDS:
        return "attestation"
    if (_identifier(receipt, "execution_scope", "observation_scope") or "").lower() == "live":
        return "live_observation"
    if kind in EXECUTION_EVIDENCE_KINDS:
        return "controlled_observation"
    return "unsupported"


def _receipt_basis(receipt: Mapping[str, Any]) -> str | None:
    """Derive a claim basis from receipt semantics, never from claim labels."""

    kind = _evidence_kind(receipt)
    if kind in {"source", "code", "config", "schema"}:
        return "STATIC_DIRECT"
    if kind in {"documentation", "doc"}:
        return "DECLARED"
    if kind == "attestation":
        return "EXTERNAL_ATTESTED"
    if kind == "negative_search":
        return "STATIC_DERIVED"
    if kind in EXECUTION_EVIDENCE_KINDS:
        execution_scope = (_identifier(receipt, "execution_scope", "observation_scope") or "").lower()
        return "OBSERVED_LIVE" if kind == "live" or execution_scope == "live" else "OBSERVED_CONTROLLED"
    return None


def _inline_basis(ref: Mapping[str, Any]) -> str | None:
    kind = (_identifier(ref, "kind", "type") or "").lower().replace("-", "_")
    if kind in {"source", "code", "config", "schema"}:
        return "STATIC_DIRECT"
    if kind in {"documentation", "doc"}:
        return "DECLARED"
    if kind in {"command", "runtime", "test", "receipt", "trace"}:
        return "OBSERVED_CONTROLLED"
    return None


def _receipt_custody_key(receipt: Mapping[str, Any]) -> str:
    """Return a validator-derived identity; never trust a claimed method label."""

    kind = _evidence_kind(receipt)
    if kind in SOURCE_EVIDENCE_KINDS:
        source = receipt.get("source") if isinstance(receipt.get("source"), dict) else receipt
        path, digest = _artifact_reference(source)
        return f"static:{path or ''}:{digest or ''}"
    if kind in ATTESTATION_EVIDENCE_KINDS:
        refs = _evidence_artifact_refs(receipt)
        serialized = [(_artifact_reference(item)) for item in refs]
        return "attestation:" + _sha256_bytes(
            json.dumps(serialized, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
    refs = [(_artifact_reference(item)) for item in _evidence_artifact_refs(receipt)]
    identity = {
        "argv": receipt.get("argv"),
        "artifacts": refs,
        "execution_scope": _identifier(receipt, "execution_scope", "observation_scope"),
        "subject_identity": receipt.get("subject_identity"),
    }
    return "execution:" + _sha256_bytes(
        json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    )


def _action_classes(record: Mapping[str, Any]) -> list[str]:
    raw = record.get("action_classes", record.get("action_class", []))
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        return []
    return [item.strip() for item in raw if isinstance(item, str) and item.strip()]


def _validate_execution_receipt(
    run_dir: Path,
    root: Path | None,
    snapshot_id: str | None,
    receipt: Mapping[str, Any],
    evidence_id: str,
    kind: str,
    scope: Mapping[str, Any],
    rec: _Recorder,
) -> bool:
    """Validate a command/runtime receipt and its recorded authorization.

    Receipts are inert records: this function never executes their argv.  The
    explicit action classes are checked against the frozen scope so an
    unauthorized experiment cannot strengthen a canon claim after the fact.
    """

    valid = True
    argv = receipt.get("argv")
    if not isinstance(argv, list) or not argv or not all(isinstance(item, str) and item for item in argv):
        rec.error(f"evidence {evidence_id}: command/runtime receipt requires argv as a non-empty string array")
        valid = False
    cwd_raw = _identifier(receipt, "cwd", "working_directory")
    if not cwd_raw:
        rec.error(f"evidence {evidence_id}: command/runtime receipt requires cwd")
        valid = False
    elif root is None:
        rec.error(f"evidence {evidence_id}: execution cwd cannot bind to an absent project root")
        valid = False
    else:
        cwd_candidate = Path(cwd_raw).expanduser()
        if not cwd_candidate.is_absolute():
            rec.error(f"evidence {evidence_id}: execution cwd must be an absolute canonical path")
            valid = False
        else:
            cwd_path = cwd_candidate.resolve(strict=False)
            if not _is_within(cwd_path, root.resolve(strict=False)):
                rec.error(
                    f"evidence {evidence_id}: execution cwd is outside the closing project root"
                )
                valid = False

    started_raw = _identifier(receipt, "started_at", "start_time")
    ended_raw = _identifier(receipt, "ended_at", "end_time")
    started = _parse_time(started_raw) if started_raw else None
    ended = _parse_time(ended_raw) if ended_raw else None
    if started is None or ended is None:
        rec.error(f"evidence {evidence_id}: execution start/end must be RFC3339 with timezones")
        valid = False
    elif ended < started:
        rec.error(f"evidence {evidence_id}: execution ended before it started")
        valid = False
    captured_raw = _identifier(receipt, "captured_at")
    captured = _parse_time(captured_raw) if captured_raw else None
    if ended is not None and captured is not None and captured < ended:
        rec.error(f"evidence {evidence_id}: captured_at precedes execution end")
        valid = False
    exit_code = receipt.get("exit_code")
    signal = _identifier(receipt, "signal", "termination_signal")
    if not (isinstance(exit_code, int) and not isinstance(exit_code, bool)) and not signal:
        rec.error(f"evidence {evidence_id}: execution receipt requires integer exit_code or signal")
        valid = False
    if "timeout_seconds" not in receipt:
        rec.error(f"evidence {evidence_id}: execution receipt must explicitly record timeout_seconds (null means none)")
        valid = False
    else:
        timeout = receipt.get("timeout_seconds")
        if timeout is not None and (
            not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout < 0
        ):
            rec.error(f"evidence {evidence_id}: timeout_seconds must be null or a non-negative number")
            valid = False
    if not isinstance(receipt.get("environment"), dict):
        rec.error(f"evidence {evidence_id}: execution receipt requires a redacted environment object")
        valid = False
    if not _identifier(receipt, "executor_identity", "executor_id"):
        rec.error(f"evidence {evidence_id}: execution receipt requires executor_identity")
        valid = False
    subject_identity = receipt.get("subject_identity")
    if not isinstance(subject_identity, dict):
        rec.error(f"evidence {evidence_id}: execution receipt requires a subject_identity object")
        valid = False
    else:
        represented_snapshot = _identifier(subject_identity, "snapshot_id")
        if not snapshot_id or represented_snapshot != snapshot_id:
            rec.error(
                f"evidence {evidence_id}: subject_identity must bind closing snapshot {snapshot_id!r}"
            )
            valid = False
        represented_root = _identifier(subject_identity, "root", "project_root")
        if represented_root and root is not None:
            candidate_root = Path(represented_root).expanduser()
            candidate_root = candidate_root.resolve(strict=False)
            if candidate_root != root.resolve(strict=False):
                rec.error(f"evidence {evidence_id}: subject_identity root does not match closing root")
                valid = False
    execution_scope = (_identifier(receipt, "execution_scope", "observation_scope") or "").lower()
    if execution_scope not in {"controlled", "live"}:
        rec.error(f"evidence {evidence_id}: execution_scope must be CONTROLLED or LIVE")
        valid = False
    if kind == "live" and execution_scope != "live":
        rec.error(f"evidence {evidence_id}: live evidence must declare execution_scope LIVE")
        valid = False
    side_effects = receipt.get("side_effects")
    if not isinstance(side_effects, list) or not all(
        isinstance(item, (str, dict)) for item in side_effects
    ):
        rec.error(f"evidence {evidence_id}: side_effects must be an explicit array")
        valid = False
    cleanup_result = receipt.get("cleanup_result")
    if not isinstance(cleanup_result, str) or not cleanup_result.strip():
        rec.error(f"evidence {evidence_id}: cleanup_result must be a non-empty string")
        valid = False

    policy = scope.get("action_policy")
    classes = _action_classes(receipt)
    if not classes:
        rec.error(f"evidence {evidence_id}: execution receipt requires action_class(es)")
        valid = False
    if len(classes) != len(set(classes)):
        rec.error(f"evidence {evidence_id}: duplicate action class")
        valid = False
    if not isinstance(policy, dict):
        rec.error(f"evidence {evidence_id}: scope has no machine-readable action_policy")
        valid = False
        policy = {}
    for action_class in classes:
        if action_class not in ACTION_CLASSES:
            rec.error(f"evidence {evidence_id}: unknown action class {action_class!r}")
            valid = False
        elif policy.get(action_class) is not True:
            rec.error(f"evidence {evidence_id}: action class {action_class!r} was not authorized by scope")
            valid = False
    authorization_basis = _identifier(receipt, "authorization_basis")
    if not authorization_basis:
        rec.error(f"evidence {evidence_id}: execution receipt requires authorization_basis")
        valid = False
    else:
        basis_classes = set(
            re.findall(r"scope\.action_policy\.([a-z][a-z0-9_]*)\s*=\s*true\b", authorization_basis)
        )
        unresolved_classes = set(classes) - basis_classes
        if unresolved_classes:
            rec.error(
                f"evidence {evidence_id}: authorization_basis does not resolve frozen authorized "
                f"action classes {sorted(unresolved_classes)!r}"
            )
            valid = False
    if kind in {"test", "runtime", "controlled"} and not (
        set(classes) & {"build_test", "repo_scripts", "containers", "live_system"}
    ):
        rec.error(f"evidence {evidence_id}: controlled execution lacks a dynamic-execution action class")
        valid = False
    if execution_scope == "live":
        if "live_system" not in classes:
            rec.error(f"evidence {evidence_id}: live execution requires action class 'live_system'")
            valid = False
        ttl = receipt.get("ttl_seconds")
        if ttl is not None and (
            not isinstance(ttl, int) or isinstance(ttl, bool) or ttl < 0
        ):
            rec.error(f"evidence {evidence_id}: live ttl_seconds must be a non-negative integer")
            valid = False
        if ttl is None and not _identifier(receipt, "expires_at"):
            rec.error(f"evidence {evidence_id}: live execution requires ttl_seconds or expires_at")
            valid = False

    artifact_refs = _evidence_artifact_refs(receipt)
    if not artifact_refs:
        rec.error(f"evidence {evidence_id}: command/runtime receipt requires at least one path/hash artifact")
        valid = False
    for index, artifact in enumerate(artifact_refs):
        artifact_ok = _validate_run_artifact(
            run_dir, artifact, f"evidence {evidence_id} artifact {index}", rec
        )
        artifact_path_raw, _ = _artifact_reference(artifact)
        artifact_path = (
            _safe_relative(
                run_dir,
                artifact_path_raw,
                f"evidence {evidence_id} artifact {index}",
                rec,
            )
            if artifact_path_raw
            else None
        )
        if artifact_path is not None and not _is_within(
            artifact_path, (run_dir / "evidence").resolve()
        ):
            rec.error(f"evidence {evidence_id}: execution artifact is outside evidence/")
            artifact_ok = False
        if not artifact_ok:
            valid = False
    return valid


def _negative_search_contract_from_receipt(
    record: Mapping[str, Any],
) -> dict[str, Any]:
    """Return the pre-execution semantic invocation object a receipt seals."""

    output_path = (
        _artifact_reference(record.get("stdout"))[0]
        if isinstance(record.get("stdout"), Mapping)
        else None
    )
    tool = record.get("tool")
    no_match_codes = (
        tool.get("no_match_exit_codes") if isinstance(tool, Mapping) else None
    )

    return {
        "schema": NEGATIVE_SEARCH_INVOCATION_SCHEMA,
        "tool": tool,
        "argv_template": record.get("argv_template"),
        "contract_binding": record.get("contract_binding"),
        "query": record.get("query"),
        "patterns": record.get("patterns"),
        "pattern_binding": record.get("pattern_binding"),
        "searched_universe_id": record.get("searched_universe_id"),
        "searched_paths": record.get("searched_paths"),
        "searched_paths_sha256": record.get("searched_paths_sha256"),
        "path_binding": record.get("path_binding"),
        "excluded_paths": record.get("excluded_paths"),
        "case_sensitive": record.get("case_sensitive"),
        "encoding": record.get("encoding"),
        "expected_no_match": {
            "exit_codes": no_match_codes,
            "exit_classification": "NO_MATCH",
            "result": "NO_MATCHES",
            "matches": [],
            "search_errors": [],
        },
        "result_artifact_path": output_path,
        "result_binding": record.get("result_binding"),
    }


def _negative_search_result_from_receipt(
    record: Mapping[str, Any], contract_digest: str
) -> dict[str, Any]:
    return {
        "schema": NEGATIVE_SEARCH_RESULT_SCHEMA,
        "invocation_contract_sha256": contract_digest,
        "searched_universe_id": record.get("searched_universe_id"),
        "searched_paths_sha256": record.get("searched_paths_sha256"),
        "exit_code": record.get("exit_code"),
        "exit_classification": record.get("exit_classification"),
        "result": record.get("result"),
        "matches": record.get("matches"),
        "search_errors": record.get("search_errors"),
    }


def _validated_evidence_artifact_path(
    run_dir: Path,
    reference: Any,
    label: str,
    rec: _Recorder,
) -> Path | None:
    if not isinstance(reference, Mapping):
        rec.error(f"{label}: artifact reference must be an object")
        return None
    if not _validate_run_artifact(run_dir, reference, label, rec):
        return None
    path_raw, _ = _artifact_reference(reference)
    path = _safe_relative(run_dir, path_raw, label, rec) if path_raw else None
    if path is not None and not _is_within(path, (run_dir / "evidence").resolve()):
        rec.error(f"{label}: artifact is outside evidence/")
        return None
    return path


def _validate_canonical_json_artifact(
    run_dir: Path,
    reference: Any,
    expected: Mapping[str, Any],
    label: str,
    rec: _Recorder,
) -> bool:
    path = _validated_evidence_artifact_path(run_dir, reference, label, rec)
    if path is None:
        return False
    try:
        raw = path.read_bytes()
        parsed = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        rec.error(f"{label}: cannot parse canonical JSON artifact: {exc}")
        return False
    valid = True
    if parsed != expected:
        rec.error(f"{label}: artifact object does not exactly match its receipt binding")
        valid = False
    if raw != _canonical_json_bytes(expected):
        rec.error(f"{label}: artifact bytes are not canonical JSON")
        valid = False
    return valid


def _validate_negative_search_contract(
    run_dir: Path,
    record: Mapping[str, Any],
    evidence_id: str,
    inventory_paths: set[str],
    universe_id: str | None,
    scope: Mapping[str, Any],
    rec: _Recorder,
) -> bool:
    """Validate exact negative-search plan, invocation, and result custody."""

    valid = True
    query = _identifier(record, "query")
    patterns = record.get("patterns")
    searched_paths = record.get("searched_paths")
    excluded_paths = record.get("excluded_paths")
    errors = record.get("search_errors")
    tool = record.get("tool")
    evasion_limits = record.get("evasion_limits")
    matches = record.get("matches")
    result_state = (_identifier(record, "result", "outcome") or "").upper()
    argv = record.get("argv")

    if not query:
        rec.error(f"evidence {evidence_id}: negative_search requires a non-empty query")
        valid = False
    if not isinstance(patterns, list) or not patterns or not all(
        isinstance(value, str) and value for value in patterns
    ):
        rec.error(
            f"evidence {evidence_id}: negative_search patterns must be a non-empty string array"
        )
        valid = False
        pattern_values: list[str] = []
    else:
        pattern_values = list(patterns)
    if universe_id is None or _identifier(record, "searched_universe_id") != universe_id:
        rec.error(f"evidence {evidence_id}: negative_search does not bind the closing universe")
        valid = False
    if (
        not isinstance(searched_paths, list)
        or not all(isinstance(value, str) and value for value in searched_paths)
        or set(searched_paths) != inventory_paths
        or len(searched_paths) != len(inventory_paths)
    ):
        rec.error(
            f"evidence {evidence_id}: negative_search searched_paths must exactly equal the inventory universe"
        )
        valid = False
        searched_path_values: list[str] = []
    else:
        searched_path_values = list(searched_paths)
    expected_path_digest = _ordered_string_list_digest(searched_path_values)
    if _identifier(record, "searched_paths_sha256") != expected_path_digest:
        rec.error(
            f"evidence {evidence_id}: negative_search searched_paths_sha256 does not bind its ordered full path list"
        )
        valid = False
    expected_exclusions = scope.get("exclude_globs", [])
    if not isinstance(excluded_paths, list) or excluded_paths != expected_exclusions:
        rec.error(
            f"evidence {evidence_id}: negative_search excluded_paths does not equal frozen exclusions"
        )
        valid = False
    if not isinstance(record.get("case_sensitive"), bool) or not _identifier(
        record, "encoding"
    ):
        rec.error(
            f"evidence {evidence_id}: negative_search requires case_sensitive and encoding"
        )
        valid = False
    if not isinstance(errors, list) or errors:
        rec.error(
            f"evidence {evidence_id}: negative_search must record an empty search_errors array"
        )
        valid = False

    no_match_codes: list[int] = []
    if not isinstance(tool, Mapping) or not _identifier(tool, "name") or not _identifier(
        tool, "version"
    ):
        rec.error(f"evidence {evidence_id}: negative_search requires tool name/version")
        valid = False
    else:
        raw_codes = tool.get("no_match_exit_codes")
        if (
            not isinstance(raw_codes, list)
            or not raw_codes
            or not all(
                isinstance(value, int)
                and not isinstance(value, bool)
                and value in {0, 1}
                for value in raw_codes
            )
            or len(raw_codes) != len(set(raw_codes))
        ):
            rec.error(
                f"evidence {evidence_id}: negative_search tool.no_match_exit_codes must be a unique non-empty subset of [0,1]"
            )
            valid = False
        else:
            no_match_codes = list(raw_codes)
        if isinstance(argv, list) and argv and isinstance(argv[0], str):
            executable_name = re.split(r"[/\\]", argv[0])[-1]
            if executable_name != _identifier(tool, "name"):
                rec.error(
                    f"evidence {evidence_id}: negative_search tool.name does not equal argv[0] basename"
                )
                valid = False
        else:
            rec.error(f"evidence {evidence_id}: negative_search requires executable argv")
            valid = False

    if not isinstance(evasion_limits, list) or not evasion_limits or not all(
        isinstance(value, str) and value for value in evasion_limits
    ):
        rec.error(
            f"evidence {evidence_id}: negative_search requires explicit evasion_limits"
        )
        valid = False
    elif not set(evasion_limits).issubset(set(record.get("limitations", []))):
        rec.error(
            f"evidence {evidence_id}: negative_search evasion_limits must be promoted to limitations"
        )
        valid = False
    if result_state != "NO_MATCHES" or matches != []:
        rec.error(
            f"evidence {evidence_id}: negative_search absence requires result=NO_MATCHES and matches=[]"
        )
        valid = False
    if _identifier(record, "exit_classification") != "NO_MATCH":
        rec.error(
            f"evidence {evidence_id}: negative_search exit_classification must be NO_MATCH"
        )
        valid = False
    exit_code = record.get("exit_code")
    if (
        not isinstance(exit_code, int)
        or isinstance(exit_code, bool)
        or exit_code not in no_match_codes
    ):
        rec.error(
            f"evidence {evidence_id}: negative_search exit_code is not an allowed no-match code"
        )
        valid = False
    if (
        not isinstance(argv, list)
        or query not in argv
        or universe_id not in argv
    ):
        rec.error(
            f"evidence {evidence_id}: negative_search argv is not bound to its exact query and universe"
        )
        valid = False

    pattern_binding = record.get("pattern_binding")
    if not isinstance(pattern_binding, Mapping):
        rec.error(
            f"evidence {evidence_id}: negative_search requires pattern_binding"
        )
        valid = False
    else:
        binding_mode = (_identifier(pattern_binding, "mode") or "").lower()
        if binding_mode == "argv":
            indices = pattern_binding.get("argv_indices")
            if (
                not isinstance(indices, list)
                or len(indices) != len(pattern_values)
                or not all(
                    isinstance(index, int)
                    and not isinstance(index, bool)
                    and isinstance(argv, list)
                    and 0 < index < len(argv)
                    for index in indices
                )
                or len(indices) != len(set(indices))
                or not isinstance(argv, list)
                or any(argv[index] != pattern for index, pattern in zip(indices, pattern_values))
            ):
                rec.error(
                    f"evidence {evidence_id}: negative_search argv pattern binding is not exact"
                )
                valid = False
        elif binding_mode == "artifact":
            pattern_artifact = pattern_binding.get("artifact")
            expected_pattern_document = {
                "schema": NEGATIVE_SEARCH_PATTERNS_SCHEMA,
                "patterns": pattern_values,
            }
            if not _validate_canonical_json_artifact(
                run_dir,
                pattern_artifact,
                expected_pattern_document,
                f"evidence {evidence_id} negative-search pattern artifact",
                rec,
            ):
                valid = False
            pattern_path, pattern_digest = (
                _artifact_reference(pattern_artifact)
                if isinstance(pattern_artifact, Mapping)
                else (None, None)
            )
            path_index = pattern_binding.get("argv_path_index")
            digest_index = pattern_binding.get("argv_sha256_index")
            if (
                not isinstance(argv, list)
                or not isinstance(path_index, int)
                or isinstance(path_index, bool)
                or not isinstance(digest_index, int)
                or isinstance(digest_index, bool)
                or path_index <= 0
                or digest_index <= 0
                or path_index >= len(argv)
                or digest_index >= len(argv)
                or argv[path_index] != pattern_path
                or argv[digest_index] != pattern_digest
            ):
                rec.error(
                    f"evidence {evidence_id}: negative_search pattern artifact path/digest are not argv-bound"
                )
                valid = False
        else:
            rec.error(
                f"evidence {evidence_id}: negative_search pattern_binding.mode must be argv or artifact"
            )
            valid = False

    path_binding = record.get("path_binding")
    if not isinstance(path_binding, Mapping):
        rec.error(f"evidence {evidence_id}: negative_search requires path_binding")
        valid = False
    else:
        path_binding_mode = (_identifier(path_binding, "mode") or "").lower()
        if path_binding_mode == "argv":
            path_indices = path_binding.get("argv_indices")
            if (
                not isinstance(path_indices, list)
                or len(path_indices) != len(searched_path_values)
                or not all(
                    isinstance(index, int)
                    and not isinstance(index, bool)
                    and isinstance(argv, list)
                    and 0 < index < len(argv)
                    for index in path_indices
                )
                or len(path_indices) != len(set(path_indices))
                or not isinstance(argv, list)
                or any(
                    argv[index] != path
                    for index, path in zip(path_indices, searched_path_values)
                )
            ):
                rec.error(
                    f"evidence {evidence_id}: negative_search argv path binding is not exact"
                )
                valid = False
        elif path_binding_mode == "artifact":
            path_artifact = path_binding.get("artifact")
            expected_path_document = {
                "schema": NEGATIVE_SEARCH_PATHS_SCHEMA,
                "searched_universe_id": universe_id,
                "searched_paths": searched_path_values,
                "searched_paths_sha256": expected_path_digest,
                "excluded_paths": excluded_paths,
            }
            if not _validate_canonical_json_artifact(
                run_dir,
                path_artifact,
                expected_path_document,
                f"evidence {evidence_id} negative-search path artifact",
                rec,
            ):
                valid = False
            path_artifact_path, path_artifact_digest = (
                _artifact_reference(path_artifact)
                if isinstance(path_artifact, Mapping)
                else (None, None)
            )
            path_index = path_binding.get("argv_path_index")
            digest_index = path_binding.get("argv_sha256_index")
            if (
                not isinstance(argv, list)
                or not isinstance(path_index, int)
                or isinstance(path_index, bool)
                or not isinstance(digest_index, int)
                or isinstance(digest_index, bool)
                or path_index <= 0
                or digest_index <= 0
                or path_index >= len(argv)
                or digest_index >= len(argv)
                or argv[path_index] != path_artifact_path
                or argv[digest_index] != path_artifact_digest
            ):
                rec.error(
                    f"evidence {evidence_id}: negative_search path artifact path/digest are not argv-bound"
                )
                valid = False
        else:
            rec.error(
                f"evidence {evidence_id}: negative_search path_binding.mode must be argv or artifact"
            )
            valid = False

    expected_contract = _negative_search_contract_from_receipt(record)
    raw_contract = record.get("invocation_contract")
    if not isinstance(raw_contract, Mapping) or dict(raw_contract) != expected_contract:
        rec.error(
            f"evidence {evidence_id}: negative_search invocation_contract does not exactly bind receipt semantics"
        )
        valid = False
        contract_object: Mapping[str, Any] = expected_contract
    else:
        contract_object = raw_contract
    canonical_contract_digest = _sha256_bytes(
        _canonical_json_bytes(contract_object)
    )
    contract_reference = record.get("invocation_contract_artifact")
    contract_reference_digest = (
        _artifact_reference(contract_reference)[1]
        if isinstance(contract_reference, Mapping)
        else None
    )
    if (
        _identifier(record, "invocation_contract_sha256")
        != canonical_contract_digest
        or contract_reference_digest != canonical_contract_digest
    ):
        rec.error(
            f"evidence {evidence_id}: negative_search invocation contract digest/custody mismatch"
        )
        valid = False
    if not _validate_canonical_json_artifact(
        run_dir,
        contract_reference,
        contract_object,
        f"evidence {evidence_id} negative-search invocation contract",
        rec,
    ):
        valid = False

    argv_template = record.get("argv_template")
    if (
        not isinstance(argv_template, list)
        or not argv_template
        or not all(isinstance(value, str) and value for value in argv_template)
        or argv_template.count(NEGATIVE_SEARCH_DIGEST_PLACEHOLDER) != 1
    ):
        rec.error(
            f"evidence {evidence_id}: negative_search argv_template requires exactly one invocation-digest placeholder"
        )
        valid = False
    else:
        expected_argv = [
            canonical_contract_digest
            if value == NEGATIVE_SEARCH_DIGEST_PLACEHOLDER
            else value
            for value in argv_template
        ]
        if argv != expected_argv:
            rec.error(
                f"evidence {evidence_id}: negative_search argv does not exactly instantiate argv_template"
            )
            valid = False

    contract_path, _ = (
        _artifact_reference(contract_reference)
        if isinstance(contract_reference, Mapping)
        else (None, None)
    )
    contract_binding = record.get("contract_binding")
    if not isinstance(contract_binding, Mapping):
        rec.error(
            f"evidence {evidence_id}: negative_search requires contract_binding"
        )
        valid = False
    else:
        path_index = contract_binding.get("argv_path_index")
        digest_index = contract_binding.get("argv_sha256_index")
        if (
            not isinstance(argv, list)
            or not isinstance(path_index, int)
            or isinstance(path_index, bool)
            or not isinstance(digest_index, int)
            or isinstance(digest_index, bool)
            or path_index <= 0
            or digest_index <= 0
            or path_index >= len(argv)
            or digest_index >= len(argv)
            or argv[path_index] != contract_path
            or argv[digest_index] != canonical_contract_digest
        ):
            rec.error(
                f"evidence {evidence_id}: negative_search contract artifact path/digest are not argv-bound"
            )
            valid = False

    output_path, _ = (
        _artifact_reference(record.get("stdout"))
        if isinstance(record.get("stdout"), Mapping)
        else (None, None)
    )
    if not output_path or output_path == contract_path:
        rec.error(
            f"evidence {evidence_id}: negative_search requires a distinct stdout result artifact"
        )
        valid = False
    result_binding = record.get("result_binding")
    result_path_index = (
        result_binding.get("argv_path_index")
        if isinstance(result_binding, Mapping)
        else None
    )
    if (
        not isinstance(argv, list)
        or not isinstance(result_path_index, int)
        or isinstance(result_path_index, bool)
        or result_path_index <= 0
        or result_path_index >= len(argv)
        or argv[result_path_index] != output_path
    ):
        rec.error(
            f"evidence {evidence_id}: negative_search result artifact path is not argv-bound"
        )
        valid = False
    expected_result_document = _negative_search_result_from_receipt(
        record, canonical_contract_digest
    )
    if not _validate_canonical_json_artifact(
        run_dir,
        record.get("stdout"),
        expected_result_document,
        f"evidence {evidence_id} negative-search structured result",
        rec,
    ):
        valid = False
    return valid


def _validate_challenge_method_receipt(
    run_dir: Path,
    receipt: Mapping[str, Any],
    evidence_id: str,
    sweep: Mapping[str, Any],
    sweep_id: str,
    input_unit_ids: set[str],
    input_edge_ids: set[str],
    rec: _Recorder,
) -> tuple[bool, str | None, set[str], set[str]]:
    """Validate one reciprocal, artifact-sealed challenge method observation.

    Challenge counts are derived only from the returned sets.  The enclosing
    sweep's prose labels and integer counters are never evidence.
    """

    valid = receipt.get("__valid__") is True
    if not valid:
        rec.error(
            f"challenge {sweep_id}: method evidence {evidence_id!r} is not a current valid receipt",
            category="incomplete",
        )
    if _identifier(receipt, "challenge_id") != sweep_id:
        rec.error(
            f"challenge {sweep_id}: method evidence {evidence_id!r} does not point back to its exact challenge_id"
        )
        valid = False
    examiner_id = _identifier(sweep, "examiner_id", "examiner")
    if not examiner_id or _identifier(receipt, "examiner_id", "examiner") != examiner_id:
        rec.error(
            f"challenge {sweep_id}: method evidence {evidence_id!r} is not bound to the challenge examiner"
        )
        valid = False
    snapshot_id = _identifier(sweep, "snapshot_id")
    if not snapshot_id or _identifier(receipt, "snapshot_id") != snapshot_id:
        rec.error(
            f"challenge {sweep_id}: method evidence {evidence_id!r} is not bound to the challenge snapshot"
        )
        valid = False
    if (_identifier(receipt, "applicability") or "").upper() != "EXACT":
        rec.error(
            f"challenge {sweep_id}: method evidence {evidence_id!r} must have EXACT applicability"
        )
        valid = False
    sealed_at_raw = _identifier(sweep, "sealed_at")
    captured_at_raw = _identifier(receipt, "captured_at")
    sealed_at = _parse_time(sealed_at_raw) if sealed_at_raw else None
    captured_at = _parse_time(captured_at_raw) if captured_at_raw else None
    if sealed_at is None or captured_at is None or captured_at > sealed_at:
        rec.error(
            f"challenge {sweep_id}: method evidence {evidence_id!r} was not captured by sealed_at"
        )
        valid = False

    contract_raw = receipt.get("challenge_method")
    if not isinstance(contract_raw, Mapping):
        rec.error(
            f"challenge {sweep_id}: method evidence {evidence_id!r} lacks challenge_method contract"
        )
        return False, None, set(), set()
    contract = dict(contract_raw)
    method_kind = (_identifier(contract, "method_kind") or "").lower()
    common_keys = {
        "schema",
        "challenge_id",
        "method_kind",
        "examiner_id",
        "snapshot_id",
        "input_universe_id",
        "resulting_universe_id",
        "input_inventory_id",
        "resulting_inventory_id",
        "input_unit_ids",
        "input_unit_digest",
        "input_edge_ids",
        "input_edge_digest",
    }
    method_keys = (
        {
            "observed_unit_ids",
            "observed_unit_digest",
            "observed_edge_ids",
            "observed_edge_digest",
            "scan_errors",
        }
        if method_kind == "inventory_rescan"
        else {"negative_search_evidence_id"}
        if method_kind == "negative_space_search"
        else set()
    )
    if method_kind not in CHALLENGE_METHOD_KINDS:
        rec.error(
            f"challenge {sweep_id}: method evidence {evidence_id!r} has unsupported exact method semantics {method_kind!r}"
        )
        valid = False
    if set(contract) != common_keys | method_keys:
        rec.error(
            f"challenge {sweep_id}: method evidence {evidence_id!r} challenge_method fields do not exactly match {CHALLENGE_METHOD_SCHEMA}"
        )
        valid = False
    expected_bindings = {
        "schema": CHALLENGE_METHOD_SCHEMA,
        "challenge_id": sweep_id,
        "examiner_id": examiner_id,
        "snapshot_id": snapshot_id,
        "input_universe_id": _identifier(sweep, "input_universe_id"),
        "resulting_universe_id": _identifier(
            sweep, "resulting_universe_id", "integrated_universe_id", "universe_id"
        ),
        "input_inventory_id": _identifier(sweep, "input_inventory_id"),
        "resulting_inventory_id": _identifier(sweep, "resulting_inventory_id"),
    }
    for name, expected in expected_bindings.items():
        if contract.get(name) != expected:
            rec.error(
                f"challenge {sweep_id}: method evidence {evidence_id!r} contract {name} does not match the sweep"
            )
            valid = False

    def bound_ids(name: str, expected: set[str]) -> tuple[set[str], bool]:
        raw = contract.get(name)
        values = list(raw) if isinstance(raw, list) and all(
            isinstance(item, str) and item for item in raw
        ) else []
        okay = bool(raw == sorted(set(values)) and set(values) == expected)
        if not okay:
            rec.error(
                f"challenge {sweep_id}: method evidence {evidence_id!r} {name} does not exactly bind the method input"
            )
        digest_name = name.removesuffix("_ids") + "_digest"
        if _identifier(contract, digest_name) != _id_list_digest(values):
            rec.error(
                f"challenge {sweep_id}: method evidence {evidence_id!r} {digest_name} does not bind {name}"
            )
            okay = False
        return set(values), okay

    _, units_ok = bound_ids("input_unit_ids", input_unit_ids)
    _, edges_ok = bound_ids("input_edge_ids", input_edge_ids)
    valid = valid and units_ok and edges_ok

    contract_digest = _sha256_bytes(_canonical_json_bytes(contract))
    artifact = receipt.get("challenge_method_artifact")
    artifact_path, artifact_digest = (
        _artifact_reference(artifact) if isinstance(artifact, Mapping) else (None, None)
    )
    if (
        _identifier(receipt, "challenge_method_sha256") != contract_digest
        or artifact_digest != contract_digest
    ):
        rec.error(
            f"challenge {sweep_id}: method evidence {evidence_id!r} challenge_method digest/custody mismatch"
        )
        valid = False
    if not _validate_canonical_json_artifact(
        run_dir,
        artifact,
        contract,
        f"challenge {sweep_id} method evidence {evidence_id} contract",
        rec,
    ):
        valid = False
    artifact_refs = {
        _artifact_reference(reference)
        for reference in _evidence_artifact_refs(receipt)
    }
    if not artifact_path or (artifact_path, artifact_digest) not in artifact_refs:
        rec.error(
            f"challenge {sweep_id}: method evidence {evidence_id!r} contract artifact is not reciprocally held by the receipt"
        )
        valid = False

    discovered_units: set[str] = set()
    discovered_edges: set[str] = set()
    receipt_kind = _evidence_kind(receipt)
    if method_kind == "inventory_rescan":
        if receipt_kind != "command":
            rec.error(
                f"challenge {sweep_id}: inventory_rescan method {evidence_id!r} must be a validated command receipt"
            )
            valid = False
        argv = receipt.get("argv")
        required_argv_bindings = {
            sweep_id,
            _identifier(sweep, "input_universe_id"),
            _identifier(sweep, "input_inventory_id"),
            _id_list_digest(input_unit_ids),
            _id_list_digest(input_edge_ids),
        }
        if not isinstance(argv, list) or not required_argv_bindings.issubset(
            {item for item in argv if isinstance(item, str)}
        ):
            rec.error(
                f"challenge {sweep_id}: inventory_rescan method {evidence_id!r} argv does not bind challenge, input universe/inventory, and exact unit/edge digests"
            )
            valid = False
        errors = contract.get("scan_errors")
        if not isinstance(errors, list) or errors:
            rec.error(
                f"challenge {sweep_id}: inventory_rescan method {evidence_id!r} must record scan_errors=[]"
            )
            valid = False

        def observed_ids(name: str) -> tuple[set[str], bool]:
            raw = contract.get(name)
            values = list(raw) if isinstance(raw, list) and all(
                isinstance(item, str) and item for item in raw
            ) else []
            okay = raw == sorted(set(values))
            if not okay:
                rec.error(
                    f"challenge {sweep_id}: inventory_rescan method {evidence_id!r} {name} must be a canonical unique id array"
                )
            digest_name = name.removesuffix("_ids") + "_digest"
            if _identifier(contract, digest_name) != _id_list_digest(values):
                rec.error(
                    f"challenge {sweep_id}: inventory_rescan method {evidence_id!r} {digest_name} does not bind {name}"
                )
                okay = False
            return set(values), okay

        observed_units, observed_units_ok = observed_ids("observed_unit_ids")
        observed_edges, observed_edges_ok = observed_ids("observed_edge_ids")
        if not input_unit_ids.issubset(observed_units) or not input_edge_ids.issubset(observed_edges):
            rec.error(
                f"challenge {sweep_id}: inventory_rescan method {evidence_id!r} silently drops input units or edges"
            )
            valid = False
        discovered_units = observed_units - input_unit_ids
        discovered_edges = observed_edges - input_edge_ids
        valid = valid and observed_units_ok and observed_edges_ok
    elif method_kind == "negative_space_search":
        if receipt_kind != "negative_search" or contract.get("negative_search_evidence_id") != evidence_id:
            rec.error(
                f"challenge {sweep_id}: negative_space_search method must bind its exact hardened negative_search receipt"
            )
            valid = False
        if _identifier(receipt, "searched_universe_id") != _identifier(
            sweep, "input_universe_id"
        ):
            rec.error(
                f"challenge {sweep_id}: negative_space_search method {evidence_id!r} does not search its exact input universe"
            )
            valid = False
        # A valid ari.evidence.v1 negative_search contract already proves the
        # exact invocation and derives NO_MATCHES/matches=[].  It can therefore
        # contribute zero discoveries, never an authored count.

    return valid, method_kind or None, discovered_units, discovered_edges


def _load_evidence_receipts(
    run_dir: Path,
    root: Path | None,
    snapshot_map: Mapping[str, str],
    inventory_paths: set[str],
    universe_id: str | None,
    snapshot_id: str | None,
    scope: Mapping[str, Any],
    rec: _Recorder,
) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    evidence_root = run_dir / "evidence"
    receipts: dict[str, dict[str, Any]] = {}
    file_index: dict[str, str] = {}
    if not evidence_root.is_dir():
        return receipts, file_index
    for path in sorted((item for item in evidence_root.rglob("*") if item.is_file()), key=lambda p: p.as_posix()):
        relative = path.relative_to(run_dir).as_posix()
        try:
            digest = _sha256_file(path)
        except OSError as exc:
            rec.error(f"evidence artifact cannot be hashed: {relative}: {exc}")
            continue
        file_index[relative] = digest
        if path.suffix.lower() != ".json":
            continue
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            # JSON output can itself be a redacted command artifact.  It is a
            # receipt only when it parses as an ari.evidence object.
            if path.stem.startswith("ARI-V-"):
                rec.error(f"{relative}: malformed evidence receipt: {exc}")
            continue
        if not isinstance(value, dict):
            continue
        schema = value.get("schema")
        if schema is None:
            if path.stem.startswith("ARI-V-"):
                rec.error(f"{relative}: evidence receipt is missing schema")
            continue
        if schema != "ari.evidence.v1":
            if isinstance(schema, str) and schema.startswith("ari.evidence"):
                rec.error(f"{relative}: unsupported evidence schema {schema!r}")
            continue
        evidence_id = _identifier(value, "id", "evidence_id")
        if not evidence_id or not EVIDENCE_ID_RE.fullmatch(evidence_id):
            rec.error(f"{relative}: invalid ARI-V-* evidence id")
            continue
        if evidence_id in receipts:
            rec.error(f"duplicate evidence id {evidence_id!r}: {relative} and {receipts[evidence_id]['__file__']}")
            continue
        record = dict(value)
        record["__file__"] = relative
        record["__receipt_sha256__"] = digest
        valid = True
        examiner = _identifier(record, "examiner_id", "examiner")
        independence_key = _identifier(record, "independence_key")
        applicability = (_identifier(record, "applicability") or "").upper()
        if not examiner:
            rec.error(f"evidence {evidence_id}: examiner_id is required")
            valid = False
        if not independence_key:
            rec.error(f"evidence {evidence_id}: independence_key is required")
            valid = False
        for field_name in ("conditions", "limitations"):
            field_value = record.get(field_name)
            if not isinstance(field_value, list) or not all(isinstance(item, str) for item in field_value):
                rec.error(f"evidence {evidence_id}: {field_name} must be an array of strings")
                valid = False
        if applicability not in APPLICABILITY_STATES:
            rec.error(f"evidence {evidence_id}: applicability is invalid or missing")
            valid = False
        if applicability == "CONDITIONAL" and not record.get("conditions"):
            rec.error(f"evidence {evidence_id}: CONDITIONAL applicability requires conditions")
            valid = False
        captured_at_raw = _identifier(record, "captured_at")
        captured_at = _parse_time(captured_at_raw) if captured_at_raw else None
        if captured_at is None:
            rec.error(f"evidence {evidence_id}: captured_at must be RFC3339 with a timezone")
            valid = False
        now = _datetime.datetime.now(_datetime.timezone.utc)
        if captured_at is not None and captured_at > now + _datetime.timedelta(minutes=5):
            rec.error(f"evidence {evidence_id}: captured_at is materially in the future", category="stale")
            valid = False
        expires_at_raw = _identifier(record, "expires_at")
        expires_at = _parse_time(expires_at_raw) if expires_at_raw else None
        if expires_at_raw and expires_at is None:
            rec.error(f"evidence {evidence_id}: expires_at must be RFC3339 with a timezone")
            valid = False
        ttl_present = "ttl_seconds" in record
        ttl = record.get("ttl_seconds")
        if ttl_present and (
            not isinstance(ttl, int) or isinstance(ttl, bool) or ttl < 0
        ):
            rec.error(f"evidence {evidence_id}: ttl_seconds must be a non-negative integer")
            valid = False
            ttl = None
        record_snapshot = _identifier(record, "snapshot_id")
        if snapshot_id and record_snapshot != snapshot_id:
            rec.error(
                f"evidence {evidence_id}: snapshot_id {record_snapshot!r} does not match closing snapshot {snapshot_id!r}"
            )
            valid = False
        claim_ids = record.get("claim_ids")
        if not isinstance(claim_ids, list) or not all(isinstance(item, str) for item in claim_ids):
            rec.error(f"evidence {evidence_id}: claim_ids must be an array of ids")
            valid = False
        kind = _evidence_kind(record)
        if kind not in EVIDENCE_KINDS:
            rec.error(f"evidence {evidence_id}: unsupported or missing evidence kind {kind!r}")
            valid = False
        time_class = (
            "external_receipt_seconds"
            if kind in ATTESTATION_EVIDENCE_KINDS
            or (_identifier(record, "execution_scope", "observation_scope") or "").lower()
            == "live"
            else "runtime_receipt_seconds"
            if kind in EXECUTION_EVIDENCE_KINDS
            else None
        )
        if time_class is not None:
            analysis_policy = scope.get("analysis_policy")
            ttl_policy = (
                analysis_policy.get("ttl")
                if isinstance(analysis_policy, Mapping)
                else None
            )
            maximum = ttl_policy.get(time_class) if isinstance(ttl_policy, Mapping) else None
            if not isinstance(maximum, int) or isinstance(maximum, bool) or maximum < 0:
                rec.error(
                    f"evidence {evidence_id}: frozen scope analysis_policy.ttl.{time_class} must be a non-negative integer",
                    category="incomplete",
                )
                valid = False
            elif captured_at is not None:
                explicit_duration = (
                    int((expires_at - captured_at).total_seconds())
                    if expires_at is not None
                    else None
                )
                if explicit_duration is not None and explicit_duration < 0:
                    rec.error(f"evidence {evidence_id}: expires_at predates captured_at")
                    valid = False
                if ttl is not None and ttl > maximum:
                    rec.error(
                        f"evidence {evidence_id}: ttl_seconds exceeds frozen {time_class} maximum {maximum}",
                        category="incomplete",
                    )
                    valid = False
                if explicit_duration is not None and explicit_duration > maximum:
                    rec.error(
                        f"evidence {evidence_id}: expires_at exceeds frozen {time_class} maximum {maximum}",
                        category="incomplete",
                    )
                    valid = False
                if ttl is not None and explicit_duration is not None and ttl != explicit_duration:
                    rec.error(f"evidence {evidence_id}: ttl_seconds contradicts expires_at")
                    valid = False
                effective_ttl = ttl if ttl is not None else explicit_duration
                if effective_ttl is None:
                    effective_ttl = maximum
                effective_expiry = captured_at + _datetime.timedelta(seconds=effective_ttl)
                record["__effective_ttl_seconds__"] = effective_ttl
                record["__effective_expires_at__"] = effective_expiry.isoformat()
                if effective_expiry <= now:
                    rec.error(f"evidence {evidence_id}: time-sensitive receipt has expired", category="stale")
                    valid = False
        if kind in SOURCE_EVIDENCE_KINDS:
            source = record.get("source") if isinstance(record.get("source"), dict) else record
            path_raw, expected = _artifact_reference(source)
            if not path_raw or not expected:
                rec.error(f"evidence {evidence_id}: source receipt requires root-relative path and sha256")
                valid = False
            elif not SHA256_RE.fullmatch(expected):
                rec.error(f"evidence {evidence_id}: source receipt has invalid sha256")
                valid = False
            elif root is None:
                rec.error(f"evidence {evidence_id}: source receipt cannot resolve project root")
                valid = False
            else:
                source_path = _safe_relative(root, path_raw, f"evidence {evidence_id} source", rec)
                if path_raw not in snapshot_map or snapshot_map.get(path_raw) != expected:
                    rec.error(f"evidence {evidence_id}: source path/hash does not match the closing snapshot: {path_raw!r}")
                    valid = False
                elif source_path is None or not source_path.is_file():
                    rec.error(f"evidence {evidence_id}: source file is missing: {path_raw!r}", category="stale")
                    valid = False
                elif _sha256_file(source_path) != expected:
                    rec.error(f"evidence {evidence_id}: source file drifted: {path_raw!r}", category="stale")
                    valid = False
        elif kind in EXECUTION_EVIDENCE_KINDS:
            if not _validate_execution_receipt(
                run_dir,
                root,
                snapshot_id,
                record,
                evidence_id,
                kind,
                scope,
                rec,
            ):
                valid = False
            if kind == "negative_search":
                if not _validate_negative_search_contract(
                    run_dir,
                    record,
                    evidence_id,
                    inventory_paths,
                    universe_id,
                    scope,
                    rec,
                ):
                    valid = False
        elif kind in ATTESTATION_EVIDENCE_KINDS:
            if not _identifier(record, "issuer", "author"):
                rec.error(f"evidence {evidence_id}: attestation requires issuer")
                valid = False
            if not _identifier(record, "represented_intent", "statement"):
                rec.error(f"evidence {evidence_id}: attestation requires represented_intent")
                valid = False
            if not _identifier(record, "direct_evidence_unavailable_reason", "unavailability_reason"):
                rec.error(f"evidence {evidence_id}: attestation requires why direct evidence is unavailable")
                valid = False
            artifact_refs = _evidence_artifact_refs(record)
            if not artifact_refs:
                rec.error(f"evidence {evidence_id}: attestation requires a path/hash artifact under evidence/")
                valid = False
            for index, artifact in enumerate(artifact_refs):
                if not _validate_run_artifact(run_dir, artifact, f"evidence {evidence_id} artifact {index}", rec):
                    valid = False
                path_raw, _ = _artifact_reference(artifact)
                path = _safe_relative(run_dir, path_raw, f"evidence {evidence_id} attestation", rec) if path_raw else None
                if path is not None and not _is_within(path, (run_dir / "evidence").resolve()):
                    rec.error(f"evidence {evidence_id}: attestation artifact is outside evidence/")
                    valid = False
        record["__valid__"] = valid
        receipts[evidence_id] = record
    return receipts, file_index


def _evidence_refs(claim: Mapping[str, Any]) -> list[dict[str, Any]]:
    refs: list[dict[str, Any]] = []
    for field, default_kind in (("evidence", None), ("source_evidence", "source"), ("receipts", "command")):
        value = claim.get(field, [])
        if isinstance(value, dict):
            value = [value]
        if not isinstance(value, list):
            continue
        for item in value:
            if isinstance(item, dict):
                clone = dict(item)
                if default_kind and not _identifier(clone, "kind", "type"):
                    clone["kind"] = default_kind
                refs.append(clone)
            else:
                refs.append({"__invalid__": item})
    return refs


def _evidence_path_and_hash(ref: Mapping[str, Any]) -> tuple[str | None, str | None]:
    return _identifier(ref, "path", "file", "artifact"), _identifier(ref, "sha256", "hash", "artifact_sha256")


def _validate_evidence(
    run_dir: Path,
    root: Path | None,
    snapshot_map: Mapping[str, str],
    claim_id: str,
    refs: Sequence[Mapping[str, Any]],
    rec: _Recorder,
) -> tuple[int, set[str], int, int]:
    valid = 0
    methods: set[str] = set()
    source_count = receipt_count = 0
    evidence_root = (run_dir / "evidence").resolve()
    for index, ref in enumerate(refs):
        if "__invalid__" in ref:
            rec.error(f"claim {claim_id}: evidence {index} must be an object")
            continue
        path_raw, expected = _evidence_path_and_hash(ref)
        kind = (_identifier(ref, "kind", "type") or "unspecified").lower()
        method = (_identifier(ref, "method", "capture_method") or kind).lower()
        methods.add(method)
        if not path_raw or not expected:
            rec.error(f"claim {claim_id}: evidence {index} requires path and sha256")
            continue
        if not SHA256_RE.fullmatch(expected):
            rec.error(f"claim {claim_id}: evidence {index} has invalid sha256")
            continue
        base_name = (_identifier(ref, "base", "root") or "").lower()
        is_source = kind in {"source", "code", "config", "documentation", "doc"}
        is_receipt = kind in {"command", "runtime", "test", "receipt", "trace"}
        source_under_project = base_name == "project" or (is_source and not path_raw.startswith("evidence/"))
        if source_under_project:
            if root is None:
                rec.error(f"claim {claim_id}: source evidence has no project root: {path_raw!r}")
                continue
            path = _safe_relative(root, path_raw, f"claim {claim_id} source evidence", rec)
            source_count += 1
            if path_raw not in snapshot_map:
                rec.error(f"claim {claim_id}: source evidence is absent from snapshot: {path_raw!r}")
                continue
            if snapshot_map[path_raw] != expected:
                rec.error(f"claim {claim_id}: source evidence hash differs from snapshot for {path_raw!r}")
                continue
        else:
            path = _safe_relative(run_dir, path_raw, f"claim {claim_id} evidence", rec)
            if is_receipt:
                receipt_count += 1
                if path is not None:
                    try:
                        path.relative_to(evidence_root)
                    except ValueError:
                        rec.error(f"claim {claim_id}: command/runtime receipt is outside evidence/: {path_raw!r}")
                        continue
        if path is None:
            continue
        if not path.is_file():
            rec.error(f"claim {claim_id}: evidence file is missing: {path_raw!r}")
            continue
        try:
            actual = _sha256_file(path)
        except OSError as exc:
            rec.error(f"claim {claim_id}: cannot hash evidence {path_raw!r}: {exc}")
            continue
        if actual != expected:
            rec.error(
                f"claim {claim_id}: evidence sha256 mismatch for {path_raw!r} "
                f"(recorded {expected}, current {actual})",
                category="stale" if source_under_project else "blocker",
            )
            continue
        valid += 1
    return valid, methods, source_count, receipt_count


def _claims(
    run_dir: Path,
    root: Path | None,
    snapshot_map: Mapping[str, str],
    records: Sequence[Mapping[str, Any]],
    canon_text: str,
    disagreement_ids: set[str],
    unresolved_disagreement_ids: set[str],
    evidence_receipts: Mapping[str, Mapping[str, Any]],
    section_ids: set[str],
    snapshot_id: str | None,
    full_profile: bool,
    rec: _Recorder,
) -> tuple[dict[str, int], set[str], set[str]]:
    seen: set[str] = set()
    material_ids: set[str] = set()
    sections_with_material_claims: set[str] = set()
    cited = set(CLAIM_CITATION_RE.findall(_visible_markdown(canon_text)))
    valid_evidence_claims = strong = strong_gated = source_refs = receipt_refs = 0
    material_total = material_cited = state_gated = material_state_gated = 0
    for index, claim in enumerate(records):
        claim_id = _identifier(claim, "id", "claim_id")
        label = claim_id or f"line {claim.get('__line__', index + 1)}"
        if not claim_id or not CLAIM_ID_RE.fullmatch(claim_id):
            rec.error(f"claims.jsonl: {label!r} has an invalid ARI-C-* claim id")
            continue
        if claim_id in seen:
            rec.error(f"claims.jsonl: duplicate claim id {claim_id!r}")
            continue
        seen.add(claim_id)
        if isinstance(claim, dict):
            claim["__gate_valid__"] = False
        material_raw = claim.get("material")
        if not isinstance(material_raw, bool):
            rec.error(f"claim {claim_id}: material must be an explicit boolean")
        material = material_raw is not False
        if material:
            material_total += 1
            material_ids.add(claim_id)
        if material and claim_id not in cited:
            rec.error(f"claim {claim_id} is not cited in CANON.draft.md", category="incomplete")
        elif material:
            material_cited += 1
        statement = _identifier(claim, "statement", "claim", "text")
        if not statement:
            rec.error(f"claim {claim_id} has no statement")
        section_id = _identifier(claim, "section_id")
        if not section_id:
            rec.error(f"claim {claim_id} has no section_id", category="incomplete")
        elif section_id not in section_ids:
            rec.error(f"claim {claim_id} names unknown section {section_id!r}")
        elif material:
            sections_with_material_claims.add(section_id)
        claim_snapshot = _identifier(claim, "snapshot_id")
        if snapshot_id and claim_snapshot != snapshot_id:
            rec.error(
                f"claim {claim_id} snapshot_id {claim_snapshot!r} does not match closing snapshot {snapshot_id!r}",
                category="stale",
            )

        evidence_ids_raw = claim.get("evidence_ids", [])
        if not isinstance(evidence_ids_raw, list) or not all(isinstance(item, str) for item in evidence_ids_raw):
            rec.error(f"claim {claim_id}: evidence_ids must be an array of ids")
            evidence_ids: list[str] = []
        else:
            evidence_ids = list(evidence_ids_raw)
        if len(evidence_ids) != len(set(evidence_ids)):
            rec.error(f"claim {claim_id}: duplicate evidence id in evidence_ids")
        current_receipts: list[Mapping[str, Any]] = []
        valid_receipts: list[Mapping[str, Any]] = []
        for evidence_id in evidence_ids:
            receipt = evidence_receipts.get(evidence_id)
            if receipt is None:
                rec.error(f"claim {claim_id}: dangling evidence id {evidence_id!r}")
                continue
            backrefs = receipt.get("claim_ids", [])
            if claim_id not in backrefs:
                rec.error(f"claim {claim_id}: evidence {evidence_id} does not link back to the claim")
                continue
            if receipt.get("__valid__") is True:
                current_receipts.append(receipt)
                if (_identifier(receipt, "applicability") or "UNCERTAIN").upper() != "UNCERTAIN":
                    valid_receipts.append(receipt)
        source_refs += sum(
            1
            for receipt in valid_receipts
            if (_identifier(receipt, "kind", "type") or "").lower()
            in {"source", "config", "schema", "documentation", "doc", "attestation"}
        )
        receipt_refs += sum(
            1
            for receipt in valid_receipts
            if (_identifier(receipt, "kind", "type") or "").lower()
            in {"command", "test", "runtime", "controlled", "live", "trace"}
        )

        # Inline path/hash evidence remains readable for early/survey runs, but
        # canon-grade records should use custody-bound ari.evidence.v1 IDs.
        refs = _evidence_refs(claim)
        if full_profile and material and refs:
            rec.error(
                f"claim {claim_id}: canon-grade material claims must use custody-bound evidence_ids, not inline evidence",
                category="incomplete",
            )
        inline_valid, inline_methods, source_count, receipt_count = _validate_evidence(
            run_dir, root, snapshot_map, claim_id, refs, rec
        ) if refs else (0, set(), 0, 0)
        source_refs += source_count
        receipt_refs += receipt_count
        valid = len(valid_receipts) + inline_valid
        total_refs = len(evidence_ids) + len(refs)
        receipt_methods = {_receipt_method_family(receipt) for receipt in valid_receipts}
        methods = receipt_methods | inline_methods
        examiners = {
            examiner
            for receipt in valid_receipts
            if (examiner := _identifier(receipt, "examiner_id", "examiner")) is not None
        }
        independence_keys = {_receipt_custody_key(receipt) for receipt in valid_receipts}
        if total_refs and valid == total_refs:
            valid_evidence_claims += 1
        status = (_identifier(claim, "state", "status") or "").lower().replace("-", "_").replace(" ", "_")
        gate_ok = True
        basis_raw = claim.get("basis")
        if not isinstance(basis_raw, list) or not basis_raw or not all(isinstance(item, str) for item in basis_raw):
            rec.error(f"claim {claim_id}: basis must be a non-empty array")
            bases: set[str] = set()
            gate_ok = False
        else:
            normalized_bases = [item.upper() for item in basis_raw]
            bases = set(normalized_bases)
            if len(bases) != len(normalized_bases):
                rec.error(f"claim {claim_id}: basis contains duplicates")
                gate_ok = False
            unknown_bases = bases - EVIDENCE_BASES
            if unknown_bases:
                rec.error(f"claim {claim_id}: unsupported evidence basis {sorted(unknown_bases)!r}")
                gate_ok = False
        derived_bases = {
            basis
            for receipt in current_receipts
            if (basis := _receipt_basis(receipt)) is not None
        } | {
            basis
            for ref in refs
            if (basis := _inline_basis(ref)) is not None
        }
        if bases != derived_bases:
            rec.error(
                f"claim {claim_id}: asserted basis {sorted(bases)!r} does not equal validator-derived evidence basis {sorted(derived_bases)!r}",
                category="incomplete",
            )
            gate_ok = False
        assertion_class = (
            _identifier(claim, "assertion_class", "claim_class") or ""
        ).upper()
        subject_class = (_identifier(claim, "subject_class") or "").upper()
        allowed_assertion_classes = {
            "ABSENCE",
            "DECLARED_INTENT",
            "EXTERNAL_STATE",
            "IMPLEMENTATION_BEHAVIOR",
            "RUNTIME_BEHAVIOR",
            "STRUCTURE",
        }
        allowed_subject_classes = {
            "EXTERNAL_ACTOR",
            "OPERATING_ENVIRONMENT",
            "OWNER_INTENT",
            "PROJECT",
        }
        if assertion_class not in allowed_assertion_classes:
            rec.error(f"claim {claim_id}: assertion_class is invalid or missing", category="incomplete")
            gate_ok = False
        if subject_class not in allowed_subject_classes:
            rec.error(f"claim {claim_id}: subject_class is invalid or missing", category="incomplete")
            gate_ok = False
        direct_bases = bases & {
            "STATIC_DIRECT",
            "STATIC_DERIVED",
            "OBSERVED_CONTROLLED",
            "OBSERVED_LIVE",
        }
        if assertion_class == "IMPLEMENTATION_BEHAVIOR" and not (
            bases & {"STATIC_DIRECT", "OBSERVED_CONTROLLED", "OBSERVED_LIVE"}
        ):
            rec.error(
                f"claim {claim_id}: implementation behavior requires direct static/runtime evidence; declarations or attestations cannot prove it",
                category="incomplete",
            )
            gate_ok = False
        elif assertion_class == "RUNTIME_BEHAVIOR" and not (
            bases & {"OBSERVED_CONTROLLED", "OBSERVED_LIVE"}
        ):
            rec.error(
                f"claim {claim_id}: runtime behavior requires controlled or live observation",
                category="incomplete",
            )
            gate_ok = False
        elif assertion_class == "STRUCTURE" and "STATIC_DIRECT" not in bases:
            rec.error(f"claim {claim_id}: structure requires STATIC_DIRECT evidence", category="incomplete")
            gate_ok = False
        elif assertion_class == "ABSENCE":
            has_negative_search = any(
                _evidence_kind(receipt) == "negative_search" for receipt in valid_receipts
            )
            if "STATIC_DERIVED" not in bases or not has_negative_search:
                rec.error(
                    f"claim {claim_id}: absence requires a current structured negative_search receipt",
                    category="incomplete",
                )
                gate_ok = False
        elif assertion_class == "EXTERNAL_STATE":
            externally_bound = subject_class == "EXTERNAL_ACTOR" and (
                any(value.startswith("EXTERNAL:") for value in _endpoint_ids(claim))
                or isinstance(claim.get("represented_external_root"), Mapping)
                or bool(_reference_values(claim, (), ("external_root_ids",)))
            )
            if not externally_bound or not (bases & {"OBSERVED_LIVE", "EXTERNAL_ATTESTED"}):
                rec.error(
                    f"claim {claim_id}: external state must bind an external subject and live/attested evidence",
                    category="incomplete",
                )
                gate_ok = False
            if "EXTERNAL_ATTESTED" in bases and "OBSERVED_LIVE" not in bases:
                rec.qualify(f"external state remains attestation-only: {claim_id}")
        elif assertion_class == "DECLARED_INTENT":
            if subject_class not in {"OWNER_INTENT", "EXTERNAL_ACTOR"} or not bases or not bases.issubset(
                {"DECLARED", "EXTERNAL_ATTESTED"}
            ):
                rec.error(
                    f"claim {claim_id}: declared intent is restricted to owner/external declarations",
                    category="incomplete",
                )
                gate_ok = False
            elif material:
                rec.qualify(f"material claim is declaration/intent only: {claim_id}")
        if "EXTERNAL_ATTESTED" in bases and assertion_class not in {
            "EXTERNAL_STATE",
            "DECLARED_INTENT",
        } and not direct_bases:
            rec.error(
                f"claim {claim_id}: external attestation cannot be the sole basis for {assertion_class or 'an unclassified assertion'}",
                category="incomplete",
            )
            gate_ok = False
        applicability = (_identifier(claim, "applicability") or "").upper()
        if applicability not in APPLICABILITY_STATES:
            rec.error(f"claim {claim_id}: applicability is invalid or missing")
            gate_ok = False
        if applicability == "CONDITIONAL" and not claim.get("conditions"):
            rec.error(f"claim {claim_id}: CONDITIONAL applicability requires conditions")
            gate_ok = False
        for field_name in ("conditions", "limitations", "examiner_ids"):
            value = claim.get(field_name)
            if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
                rec.error(f"claim {claim_id}: {field_name} must be an array of strings")
                gate_ok = False
        claim_conditions = set(claim.get("conditions", [])) if isinstance(claim.get("conditions"), list) else set()
        claim_limitations = set(claim.get("limitations", [])) if isinstance(claim.get("limitations"), list) else set()
        evidence_conditions = {
            condition
            for receipt in current_receipts
            for condition in receipt.get("conditions", [])
            if isinstance(condition, str)
        }
        evidence_limitations = {
            limitation
            for receipt in current_receipts
            for limitation in receipt.get("limitations", [])
            if isinstance(limitation, str)
        }
        missing_conditions = evidence_conditions - claim_conditions
        missing_limitations = evidence_limitations - claim_limitations
        if missing_conditions:
            rec.error(
                f"claim {claim_id}: conditions omit evidence constraints {sorted(missing_conditions)!r}",
                category="incomplete",
            )
            gate_ok = False
        if missing_limitations:
            rec.error(
                f"claim {claim_id}: limitations omit evidence limitations {sorted(missing_limitations)!r}",
                category="incomplete",
            )
            gate_ok = False
        applicability_rank = {"UNCERTAIN": 0, "CONDITIONAL": 1, "EXACT": 2}
        evidence_applicabilities = [
            (_identifier(receipt, "applicability") or "UNCERTAIN").upper()
            for receipt in current_receipts
        ]
        if evidence_applicabilities and applicability in applicability_rank:
            evidence_ceiling = min(applicability_rank.get(value, 0) for value in evidence_applicabilities)
            if applicability_rank[applicability] > evidence_ceiling:
                rec.error(
                    f"claim {claim_id}: applicability {applicability} outruns cited evidence",
                    category="incomplete",
                )
                gate_ok = False
        if status not in {"corroborated", "supported", "tentative", "unknown", "disputed", "stale"} | STRONG_CLAIM_STATUSES:
            rec.error(f"claim {claim_id} has unsupported or missing state {status!r}")
            gate_ok = False
        if status == "supported" and valid < 1:
            rec.error(f"claim {claim_id} is SUPPORTED without current admissible evidence", category="incomplete")
            gate_ok = False
        if status == "supported" and applicability == "UNCERTAIN":
            rec.error(f"claim {claim_id} is SUPPORTED with UNCERTAIN applicability; use TENTATIVE", category="incomplete")
            gate_ok = False
        if full_profile and material and status not in {"unknown", "disputed", "stale"} and not evidence_ids:
            rec.error(
                f"claim {claim_id}: canon-grade material claim has no custody-bound evidence receipt",
                category="incomplete",
            )
            gate_ok = False
        if status in STRONG_CLAIM_STATUSES:
            strong += 1
            assertion_support_bases = {
                "IMPLEMENTATION_BEHAVIOR": {
                    "STATIC_DIRECT",
                    "OBSERVED_CONTROLLED",
                    "OBSERVED_LIVE",
                },
                "RUNTIME_BEHAVIOR": {"OBSERVED_CONTROLLED", "OBSERVED_LIVE"},
                "STRUCTURE": {"STATIC_DIRECT"},
                "ABSENCE": {"STATIC_DERIVED"},
                "EXTERNAL_STATE": {"OBSERVED_LIVE", "EXTERNAL_ATTESTED"},
                "DECLARED_INTENT": {"DECLARED", "EXTERNAL_ATTESTED"},
            }.get(assertion_class, set())
            assertion_methods = {
                _receipt_method_family(receipt)
                for receipt in valid_receipts
                if _receipt_basis(receipt) in assertion_support_bases
            }
            corroboration_ok = (
                valid >= 2
                and len(methods) >= 2
                and len(assertion_methods) >= 2
                and len(examiners) >= 2
                and len(independence_keys) >= 2
                and claim.get("counterevidence_checked") is True
                and (_identifier(claim, "applicability") or "UNCERTAIN").upper() != "UNCERTAIN"
            )
            if corroboration_ok:
                strong_gated += 1
            else:
                rec.error(
                    f"claim {claim_id} uses strong state {status!r} without current evidence/method diversity, "
                    "independent examiners, counterevidence check, and applicable scope",
                    category="incomplete",
                )
                gate_ok = False
        if status == "tentative" and material:
            if valid < 1:
                rec.error(
                    f"claim {claim_id} is material and TENTATIVE without current admissible evidence",
                    category="incomplete",
                )
                gate_ok = False
            if not claim.get("conditions") and not claim.get("limitations"):
                rec.error(
                    f"claim {claim_id} is TENTATIVE without an explicit condition or limitation",
                    category="incomplete",
                )
                gate_ok = False
            rec.qualify(f"material claim remains tentative: {claim_id}")
        if status == "stale":
            rec.error(f"claim is explicitly stale: {claim_id}", category="stale")
            gate_ok = False
        if status in {"unknown", "disputed", "unresolved"}:
            disagreement_id = _identifier(claim, "disagreement_id", "dispute_id")
            if not disagreement_id or disagreement_id not in disagreement_ids:
                rec.error(
                    f"claim {claim_id} is {status} but lacks a valid disagreement_id",
                    category="incomplete",
                )
                gate_ok = False
            elif disagreement_id not in unresolved_disagreement_ids:
                rec.error(
                    f"claim {claim_id} is {status} but its disagreement {disagreement_id!r} is resolved",
                    category="incomplete",
                )
                gate_ok = False
        if gate_ok:
            state_gated += 1
            if material:
                material_state_gated += 1
            if isinstance(claim, dict):
                claim["__gate_valid__"] = True
    undefined = cited - seen
    for claim_id in sorted(undefined):
        rec.error(f"CANON.draft.md cites undefined claim {claim_id}")
    if full_profile:
        if not seen:
            rec.error("canon-grade run has no claims", category="incomplete")
        for section_id in sorted(section_ids - sections_with_material_claims):
            rec.error(
                f"section {section_id!r} has no material claim in the canon ledger",
                category="incomplete",
            )
    return {
        "total": len(records),
        "unique_ids": len(seen),
        "cited_in_canon": len(seen & cited),
        "material": material_total,
        "material_cited_in_canon": material_cited,
        "claims_with_all_evidence_current": valid_evidence_claims,
        "claims_meeting_state_gate": state_gated,
        "material_claims_meeting_state_gate": material_state_gated,
        "strong_status_claims": strong,
        "strong_status_claims_with_method_diversity": strong_gated,
        "source_evidence_references": source_refs,
        "command_runtime_receipt_references": receipt_refs,
        "undefined_canon_citations": len(undefined),
    }, seen, material_ids


def _disagreements(
    records: Sequence[Mapping[str, Any]], canon_text: str, rec: _Recorder
) -> tuple[dict[str, int], set[str], set[str]]:
    seen: set[str] = set()
    unresolved: set[str] = set()
    cited = set(DISAGREEMENT_CITATION_RE.findall(_visible_markdown(canon_text)))
    open_count = load_bearing_open = resolved = 0
    for index, item in enumerate(records):
        item_id = _identifier(item, "id", "disagreement_id", "unknown_id")
        label = item_id or f"line {item.get('__line__', index + 1)}"
        if not item_id or not DISAGREEMENT_ID_RE.fullmatch(item_id):
            rec.error(f"disagreements.jsonl: {label!r} has an invalid ARI-D-* id")
            continue
        if item_id in seen:
            rec.error(f"disagreements.jsonl: duplicate disagreement id {item_id!r}")
            continue
        seen.add(item_id)
        status = (_identifier(item, "state", "status") or "open").lower()
        is_open = status in OPEN_DISAGREEMENT_STATUSES or status == "blocked"
        if is_open:
            unresolved.add(item_id)
            open_count += 1
            if item_id not in cited:
                rec.error(
                    f"open disagreement/unknown {item_id} is not explicit in CANON.draft.md",
                    category="incomplete",
                )
            if item.get("load_bearing") is True or item.get("blocking") is True or status == "blocked":
                load_bearing_open += 1
                rec.error(f"load-bearing disagreement/unknown remains open: {item_id}")
            else:
                rec.qualify(f"non-load-bearing disagreement/unknown remains open: {item_id}")
        elif status in {"resolved", "accepted_qualification"}:
            resolved += 1
            if status == "accepted_qualification":
                if item.get("load_bearing") is True or item.get("blocking") is True:
                    rec.error(
                        f"accepted qualification cannot carry a load-bearing/blocking disagreement: {item_id}"
                    )
                unresolved.add(item_id)
                if item_id not in cited:
                    rec.error(
                        f"accepted qualification {item_id} is not explicit in CANON.draft.md",
                        category="incomplete",
                    )
                rec.qualify(f"accepted disagreement qualification remains: {item_id}")
            if not _identifier(item, "resolution", "disposition", "reason", "summary"):
                rec.error(f"resolved disagreement {item_id} has no resolution")
        else:
            rec.error(f"disagreement {item_id} has unsupported state {status!r}")
    undefined = cited - seen
    for item_id in sorted(undefined):
        rec.error(f"CANON.draft.md cites undefined disagreement {item_id}")
    return {
        "total": len(records),
        "unique_ids": len(seen),
        "open": open_count,
        "open_load_bearing": load_bearing_open,
        "resolved": resolved,
        "explicit_open_in_canon": len((seen & cited)),
        "undefined_canon_citations": len(undefined),
    }, seen, unresolved


def _disagreement_resolution_gate(
    disagreements: Sequence[Mapping[str, Any]],
    claims: Mapping[str, Mapping[str, Any]],
    evidence: Mapping[str, Mapping[str, Any]],
    rec: _Recorder,
) -> None:
    """Require current superseding proof for a RESOLVED disagreement."""

    for disagreement in disagreements:
        disagreement_id = _identifier(disagreement, "id", "disagreement_id") or "<invalid>"
        state = (_identifier(disagreement, "state", "status") or "open").lower()
        if state != "resolved":
            continue
        competing_claim_ids = set(
            _reference_values(disagreement, ("claim_id",), ("claim_ids", "competing_claim_ids"))
        )
        competing_evidence_ids = set(
            _reference_values(disagreement, ("evidence_id",), ("evidence_ids", "competing_evidence_ids"))
        )
        superseding_claim_ids = set(
            _reference_values(
                disagreement,
                ("superseding_claim_id",),
                ("superseding_claim_ids",),
            )
        )
        superseding_evidence_ids = set(
            _reference_values(
                disagreement,
                ("superseding_evidence_id",),
                ("superseding_evidence_ids",),
            )
        )
        answered_claim_ids = set(
            _reference_values(disagreement, (), ("answered_claim_ids",))
        )
        answered_evidence_ids = set(
            _reference_values(disagreement, (), ("answered_evidence_ids",))
        )
        if not competing_claim_ids and not competing_evidence_ids:
            rec.error(
                f"resolved disagreement {disagreement_id} has no machine-readable competing sides",
                category="incomplete",
            )
        if not superseding_claim_ids or not superseding_evidence_ids:
            rec.error(
                f"resolved disagreement {disagreement_id} requires superseding claim and evidence IDs",
                category="incomplete",
            )
        if answered_claim_ids != competing_claim_ids or answered_evidence_ids != competing_evidence_ids:
            rec.error(
                f"resolved disagreement {disagreement_id} does not answer every competing claim/evidence side exactly",
                category="incomplete",
            )
        for claim_id in sorted(superseding_claim_ids):
            claim = claims.get(claim_id)
            if claim is None or claim.get("__gate_valid__") is not True:
                rec.error(
                    f"resolved disagreement {disagreement_id} superseding claim {claim_id!r} is not current/admissible",
                    category="incomplete",
                )
                continue
            supersedes = set(
                _reference_values(claim, (), ("supersedes_claim_ids", "answered_claim_ids"))
            )
            if competing_claim_ids and not competing_claim_ids.issubset(supersedes):
                rec.error(
                    f"resolved disagreement {disagreement_id} superseding claim {claim_id!r} does not explicitly answer all competing claims",
                    category="incomplete",
                )
        for evidence_id in sorted(superseding_evidence_ids):
            receipt = evidence.get(evidence_id)
            if receipt is None or receipt.get("__valid__") is not True:
                rec.error(
                    f"resolved disagreement {disagreement_id} superseding evidence {evidence_id!r} is not current/admissible",
                    category="incomplete",
                )
                continue
            if not superseding_claim_ids.intersection(
                _reference_values(receipt, (), ("claim_ids",))
            ):
                rec.error(
                    f"resolved disagreement {disagreement_id} superseding evidence {evidence_id!r} does not link to a superseding claim",
                    category="incomplete",
                )


def _reference_values(record: Mapping[str, Any], singular: Sequence[str], plural: Sequence[str]) -> list[str]:
    result: list[str] = []
    for key in singular:
        value = record.get(key)
        if isinstance(value, str) and value:
            result.append(value)
    for key in plural:
        value = record.get(key)
        if isinstance(value, list):
            result.extend(item for item in value if isinstance(item, str) and item)
    return result


def _cross_reference_check(
    claims: Sequence[Mapping[str, Any]],
    edges: Sequence[Mapping[str, Any]],
    disagreements: Sequence[Mapping[str, Any]],
    evidence: Mapping[str, Mapping[str, Any]],
    claim_ids: set[str],
    disagreement_ids: set[str],
    rec: _Recorder,
) -> None:
    evidence_ids = set(evidence)
    for claim in claims:
        claim_id = _identifier(claim, "id", "claim_id") or "<invalid claim>"
        for dependency in _reference_values(claim, (), ("depends_on_claims", "depends_on_claim_ids")):
            if dependency not in claim_ids:
                rec.error(f"claim {claim_id}: dangling claim dependency {dependency!r}")
            if dependency == claim_id:
                rec.error(f"claim {claim_id}: direct self-dependency is invalid")
    for evidence_id, receipt in evidence.items():
        for claim_id in _reference_values(receipt, (), ("claim_ids",)):
            if claim_id not in claim_ids:
                rec.error(f"evidence {evidence_id}: dangling claim id {claim_id!r}")
    for edge in edges:
        edge_id = _identifier(edge, "id", "edge_id") or "<invalid edge>"
        claim_refs = _reference_values(
            edge,
            ("producer_claim_id", "consumer_claim_id", "source_claim_id", "destination_claim_id"),
            ("producer_claim_ids", "consumer_claim_ids", "claim_ids"),
        )
        evidence_refs = _reference_values(
            edge,
            ("producer_evidence_id", "consumer_evidence_id"),
            ("producer_evidence_ids", "consumer_evidence_ids", "evidence_ids"),
        )
        for endpoint_name in ("producer", "consumer", "producer_reconciliation", "consumer_reconciliation"):
            endpoint = edge.get(endpoint_name)
            if isinstance(endpoint, dict):
                claim_refs.extend(_reference_values(endpoint, (), ("claim_ids",)))
                evidence_refs.extend(_reference_values(endpoint, (), ("evidence_ids", "receipt_ids")))
        for claim_id in claim_refs:
            if claim_id not in claim_ids:
                rec.error(f"edge {edge_id}: dangling claim id {claim_id!r}")
        for evidence_id in evidence_refs:
            if evidence_id not in evidence_ids:
                rec.error(f"edge {edge_id}: dangling evidence id {evidence_id!r}")
    for disagreement in disagreements:
        disagreement_id = _identifier(disagreement, "id", "disagreement_id") or "<invalid disagreement>"
        for claim_id in _reference_values(
            disagreement,
            ("claim_id", "superseding_claim_id"),
            ("claim_ids", "competing_claim_ids", "superseding_claim_ids"),
        ):
            if claim_id not in claim_ids:
                rec.error(f"disagreement {disagreement_id}: dangling claim id {claim_id!r}")
        for evidence_id in _reference_values(
            disagreement,
            ("evidence_id", "superseding_evidence_id"),
            ("evidence_ids", "competing_evidence_ids", "superseding_evidence_ids"),
        ):
            if evidence_id not in evidence_ids:
                rec.error(f"disagreement {disagreement_id}: dangling evidence id {evidence_id!r}")
        linked = _identifier(disagreement, "supersedes_disagreement_id")
        if linked and linked not in disagreement_ids:
            rec.error(f"disagreement {disagreement_id}: dangling disagreement id {linked!r}")


def _material_blocks(markdown: str) -> Iterable[tuple[int, str]]:
    in_fence = False
    in_frontmatter = False
    in_comment = False
    block: list[str] = []
    start = 0
    lines = markdown.splitlines()
    for offset, line in enumerate(lines):
        number = offset + 1
        stripped = line.strip()
        if number == 1 and stripped == "---":
            in_frontmatter = True
            continue
        if in_frontmatter:
            if stripped == "---":
                in_frontmatter = False
            continue
        if in_comment:
            if "-->" in stripped:
                in_comment = False
            continue
        if stripped.startswith("<!--"):
            if "-->" not in stripped:
                in_comment = True
            if block:
                yield start, "\n".join(block)
                block = []
            continue
        if stripped.startswith("```") or stripped.startswith("~~~"):
            in_fence = not in_fence
            if block:
                yield start, "\n".join(block)
                block = []
            continue
        if in_fence:
            continue
        is_list_item = re.match(r"^(?:[-+*]|\d+[.)])\s+", stripped) is not None
        is_table_row = stripped.startswith("|") and stripped.endswith("|")
        next_is_separator = False
        if is_table_row and offset + 1 < len(lines):
            next_stripped = lines[offset + 1].strip()
            next_is_separator = re.fullmatch(r"\|?[ :|-]+\|?", next_stripped) is not None
        if is_list_item or is_table_row:
            if block:
                yield start, "\n".join(block)
                block = []
            if not next_is_separator:
                yield number, line
            continue
        structural = (
            not stripped
            or stripped.startswith("#")
            or re.fullmatch(r"[-*_]{3,}", stripped) is not None
            or re.fullmatch(r"\|?[ :|-]+\|?", stripped) is not None
        )
        if structural:
            if block:
                yield start, "\n".join(block)
                block = []
            continue
        if not block:
            start = number
        block.append(line)
    if block:
        yield start, "\n".join(block)


def _visible_markdown(markdown: str) -> str:
    """Return prose/structure outside fences, comments, and frontmatter."""

    visible: list[str] = []
    in_fence = False
    in_frontmatter = False
    in_comment = False
    for number, line in enumerate(markdown.splitlines(), 1):
        stripped = line.strip()
        if number == 1 and stripped == "---":
            in_frontmatter = True
            visible.append("")
            continue
        if in_frontmatter:
            if stripped == "---":
                in_frontmatter = False
            visible.append("")
            continue
        if in_comment:
            if "-->" in stripped:
                in_comment = False
            visible.append("")
            continue
        if stripped.startswith("<!--"):
            if "-->" not in stripped:
                in_comment = True
            visible.append("")
            continue
        if stripped.startswith("```") or stripped.startswith("~~~"):
            in_fence = not in_fence
            visible.append("")
            continue
        visible.append("" if in_fence else line)
    return "\n".join(visible)


def _strict_citations(
    canon_text: str,
    material_claim_ids: set[str],
    disagreement_ids: set[str],
    rec: _Recorder,
) -> int:
    uncited = 0
    generated_scope_prefixes = tuple(
        f"- {label}:"
        for label in (
            "Scope SHA256",
            "Canonical root",
            "Included paths",
            "Excluded globs",
            "Omission policies",
            "Authorized actions",
            "Denied actions",
            "External model sharing authorized",
            "Confidentiality boundary",
            "External roots",
            "Materiality policy",
            "Stop policy",
            "Explicit limitations",
        )
    )
    for line, block in _material_blocks(canon_text):
        if block.strip().startswith(generated_scope_prefixes):
            continue
        plain = re.sub(r"[`*_>#|\[\]()-]", " ", block)
        # Short labels and generated metadata do not assert a material fact.
        if len(re.findall(r"[A-Za-z0-9]+", plain)) < 6:
            continue
        claim_citations = set(CLAIM_CITATION_RE.findall(block))
        disagreement_citations = set(DISAGREEMENT_CITATION_RE.findall(block))
        if not claim_citations and not disagreement_citations:
            uncited += 1
            rec.error(
                f"CANON.draft.md:{line}: material prose block has no ARI claim/disagreement citation",
                category="incomplete",
            )
        elif not (claim_citations & material_claim_ids) and not (
            disagreement_citations & disagreement_ids
        ):
            uncited += 1
            rec.error(
                f"CANON.draft.md:{line}: material prose cites no material claim or valid disagreement",
                category="incomplete",
            )
    return uncited


def _raw_markdown_heading_bodies(
    markdown: str, level: int, heading: str
) -> list[str]:
    """Return raw bodies for an exact heading while ignoring headings in fences."""

    lines = markdown.splitlines()
    structural: list[tuple[int, int, str]] = []
    fence_character: str | None = None
    fence_length = 0
    for index, line in enumerate(lines):
        fence = re.match(r"^\s*(`{3,}|~{3,})", line)
        if fence_character is not None:
            if (
                fence is not None
                and fence.group(1)[0] == fence_character
                and len(fence.group(1)) >= fence_length
                and not line[fence.end() :].strip()
            ):
                fence_character = None
                fence_length = 0
            continue
        if fence is not None:
            fence_character = fence.group(1)[0]
            fence_length = len(fence.group(1))
            continue
        match = re.match(r"^(#{1,6})\s+(.+?)\s*#*\s*$", line)
        if match is not None:
            structural.append((index, len(match.group(1)), match.group(2).strip()))

    target = _heading_key(heading)
    bodies: list[str] = []
    for position, (line_index, found_level, found_heading) in enumerate(structural):
        if found_level != level or _heading_key(found_heading) != target:
            continue
        end = len(lines)
        for next_line, next_level, _next_heading in structural[position + 1 :]:
            if next_level <= level:
                end = next_line
                break
        bodies.append("\n".join(lines[line_index + 1 : end]).strip())
    return bodies


def _mermaid_fences(markdown: str) -> list[str]:
    """Extract complete Mermaid fences from one already-scoped Markdown block."""

    fences: list[str] = []
    active_character: str | None = None
    active_length = 0
    active_mermaid = False
    content: list[str] = []
    for line in markdown.splitlines():
        marker = re.match(r"^\s*(`{3,}|~{3,})([^`]*)$", line)
        if active_character is None:
            if marker is None:
                continue
            active_character = marker.group(1)[0]
            active_length = len(marker.group(1))
            active_mermaid = marker.group(2).strip().lower() == "mermaid"
            content = []
            continue
        close = re.match(
            rf"^\s*{re.escape(active_character)}{{{active_length},}}\s*$", line
        )
        if close is not None:
            if active_mermaid:
                fences.append("\n".join(content).strip())
            active_character = None
            active_length = 0
            active_mermaid = False
            content = []
            continue
        if active_mermaid:
            content.append(line)
    return fences


def _mermaid_source_readability_gate(source: str, rec: _Recorder) -> None:
    """Apply bounded source heuristics; this is not renderer-level measurement."""

    prefix = "CANON.draft.md Mermaid source-level readability gate"
    raw_lines = source.splitlines()
    lines = [line for line in raw_lines if line.strip() and not line.lstrip().startswith("%%")]
    if not lines:
        rec.error(f"{prefix}: the primary Mermaid fence is empty", category="incomplete")
        return

    overlong_lines = [index for index, line in enumerate(raw_lines, 1) if len(line) > 120]
    if overlong_lines:
        rec.error(
            f"{prefix}: source lines {overlong_lines[:5]} exceed 120 characters; wrap labels or notes",
            category="incomplete",
        )

    labels: list[str] = []
    for line in raw_lines:
        labels.extend(re.findall(r"\|([^|\n]+)\|", line))
        labels.extend(re.findall(r"[\[({]([^\])}\n]+)[\])}]", line))
    long_labels = [label.strip() for label in labels if len(label.strip()) > 64]
    if long_labels:
        rec.error(
            f"{prefix}: node/edge labels must be at most 64 characters; shorten {long_labels[0][:40]!r}",
            category="incomplete",
        )
    unwrapped_segments: list[str] = []
    for label in labels:
        wrapped = re.sub(r"<br\s*/?>", "\n", label, flags=re.I)
        for segment in wrapped.splitlines() or [wrapped]:
            visible = re.sub(r"<[^>]+>", "", segment).strip().strip("\"'")
            if len(visible) > 32:
                unwrapped_segments.append(visible)
    if unwrapped_segments:
        rec.error(
            f"{prefix}: visible label lines must be at most 32 characters; wrap {unwrapped_segments[0][:40]!r} with <br/>",
            category="incomplete",
        )

    header = lines[0].strip()
    flow = re.match(r"^(?:flowchart|graph)\s+([A-Za-z]{2})\b", header, re.I)
    sequence = re.match(r"^sequenceDiagram\b", header, re.I) is not None
    identifier = r"[A-Za-z_][A-Za-z0-9_.:-]*"

    if flow is not None:
        direction = flow.group(1).upper()
        nodes: set[str] = set()
        max_row_arrows = 0
        for line in lines[1:]:
            stripped = line.strip()
            if re.match(r"^(?:subgraph|end|direction|classDef|class|style|linkStyle)\b", stripped):
                continue
            nodes.update(
                re.findall(
                    rf"(?<![A-Za-z0-9_.:-])({identifier})\s*(?=[\[({{])",
                    line,
                )
            )
            edge_line = re.sub(r"\|[^|\n]*\|", "", line)
            arrow_count = len(
                re.findall(r"(?:--+>|==+>|-\.->|~~~|---)", edge_line)
            )
            max_row_arrows = max(max_row_arrows, arrow_count)
            if arrow_count:
                parts = re.split(r"(?:--+>|==+>|-\.->|~~~|---)", edge_line)
                first_ids = re.findall(identifier, parts[0])
                if first_ids:
                    nodes.add(first_ids[0])
                for part in parts[1:]:
                    match = re.search(identifier, part)
                    if match is not None:
                        nodes.add(match.group(0))
        node_count = len(nodes)
        if node_count > 12:
            rec.error(
                f"{prefix}: flowchart has {node_count} major nodes; keep the primary view at 12 or fewer",
                category="incomplete",
            )
        if direction in {"LR", "RL"} and (node_count > 4 or max_row_arrows > 3):
            rec.error(
                f"{prefix}: horizontal {direction} is limited to 4 nodes/3 links; use TB or TD for this larger view",
                category="incomplete",
            )
        elif node_count > 4 and direction not in {"TB", "TD"}:
            rec.error(
                f"{prefix}: flowcharts above 4 nodes must use TB or TD, not {direction}",
                category="incomplete",
            )
    elif sequence:
        participants: set[str] = set()
        for line in lines[1:]:
            declaration = re.match(
                rf"^\s*(?:participant|actor)\s+({identifier})(?:\s+as\s+(.+?))?\s*$",
                line,
                re.I,
            )
            if declaration is not None:
                participants.add(declaration.group(1))
                participant_label = (declaration.group(2) or declaration.group(1)).strip()
                if len(participant_label) > 32:
                    rec.error(
                        f"{prefix}: sequence participant labels must be at most 32 characters",
                        category="incomplete",
                    )
                    break
            message = re.match(
                rf"^\s*({identifier})\s*[-=]+>>?\s*({identifier})\s*:(.*)$",
                line,
            )
            if message is not None:
                participants.update((message.group(1), message.group(2)))
                if len(message.group(3).strip()) > 48:
                    rec.error(
                        f"{prefix}: sequence message labels must be at most 48 characters",
                        category="incomplete",
                    )
                    break
        if len(participants) > 6:
            rec.error(
                f"{prefix}: sequence diagram has {len(participants)} participants; keep the primary view at 6 or fewer",
                category="incomplete",
            )
    else:
        rec.error(
            f"{prefix}: use a bounded flowchart or sequenceDiagram for the primary briefing view",
            category="incomplete",
        )


def _canon_structure(
    canon_text: str,
    run: Mapping[str, Any],
    snapshot: Mapping[str, Any],
    full_profile: bool,
    rec: _Recorder,
) -> dict[str, int]:
    profile = (_identifier(run, "profile") or "").lower()
    survey_profile = profile == "survey"
    if not full_profile and not survey_profile:
        return {"required_surfaces": len(CANON_SURFACE_HEADINGS), "present_surfaces": 0, "reported_counts": {}}
    visible_canon = _visible_markdown(canon_text)
    if not re.search(r"(?m)^#\s+\S", visible_canon):
        rec.error("CANON.draft.md has no level-one title", category="incomplete")
    matches = list(re.finditer(r"(?m)^##\s+(.+?)\s*$", visible_canon))
    sections: dict[str, list[str]] = {}
    for index, match in enumerate(matches):
        key = _heading_key(match.group(1))
        body_end = matches[index + 1].start() if index + 1 < len(matches) else len(visible_canon)
        body = visible_canon[match.end():body_end].strip()
        sections.setdefault(key, []).append(body)
    present = 0
    for heading in CANON_SURFACE_HEADINGS:
        key = _heading_key(heading)
        bodies = sections.get(key, [])
        if not bodies:
            rec.error(f"CANON.draft.md is missing required surface heading: {heading}", category="incomplete")
            continue
        present += 1
        if len(bodies) != 1:
            rec.error(f"CANON.draft.md duplicates required surface heading: {heading}")
        if not bodies[0] or "{{" in bodies[0] or "}}" in bodies[0]:
            rec.error(f"CANON.draft.md surface is empty or still templated: {heading}", category="incomplete")

    scaffold_phrases = (
        "Document included roots, exclusions, opaque surfaces",
        "Summarize actual actors, responsibilities, runtime shapes",
        "For each component, use the invariant chapter shape",
        "Report one line per dimension in `Dimension: numerator/denominator` form",
        "For a first run, state that no prior canon baseline exists",
        "In 100–150 words, state what this project is",
        "Compress mission/users, major parts, architectural shape",
        "Trace one established operation from trigger through boundary checks",
        "Choose one evidence-compatible analogy and 4–9 memorable locations",
        "Embed one readable GitHub-renderable Mermaid view",
        "Record the frozen run, snapshot, profile/status, claim-state qualifications",
    )
    for phrase in scaffold_phrases:
        if phrase.lower() in visible_canon.lower():
            rec.error(
                f"CANON.draft.md retains untouched scaffold boilerplate: {phrase!r}",
                category="incomplete",
            )

    if full_profile:
        executive_body = (
            sections.get(_heading_key("Executive system model")) or [""]
        )[0]
        executive_matches = list(
            re.finditer(r"(?m)^###\s+(.+?)\s*$", executive_body)
        )
        expected_executive = (
            "TL;DR",
            "One-page executive brief",
            "System heartbeat",
            "Memory palace — analogy and reality bridge",
            "Grounded architecture diagram",
        )
        actual_executive = tuple(match.group(1).strip() for match in executive_matches)
        if actual_executive != expected_executive:
            rec.error(
                "CANON.draft.md Executive system model must contain the five exact "
                "terminal briefing H3 blocks in template order",
                category="incomplete",
            )
        executive_blocks: dict[str, str] = {}
        for index, match in enumerate(executive_matches):
            end = (
                executive_matches[index + 1].start()
                if index + 1 < len(executive_matches)
                else len(executive_body)
            )
            executive_blocks[match.group(1).strip()] = executive_body[match.end():end].strip()
        for heading in expected_executive:
            body = executive_blocks.get(heading, "")
            if not body:
                rec.error(
                    f"CANON.draft.md terminal briefing block is empty: {heading}",
                    category="incomplete",
                )
            elif not CLAIM_CITATION_RE.search(body) and not DISAGREEMENT_CITATION_RE.search(body):
                rec.error(
                    f"CANON.draft.md terminal briefing block lacks a direct ARI citation: {heading}",
                    category="incomplete",
                )
        palace = executive_blocks.get("Memory palace — analogy and reality bridge", "")
        if palace and (
            "reality bridge" not in palace.lower()
            or re.search(r"\bARI-(?:SEC|E)-[A-Za-z0-9_.:-]+\b", palace) is None
        ):
            rec.error(
                "CANON.draft.md memory palace requires a literal reality bridge to ARI section/edge IDs",
                category="incomplete",
            )
        diagram = executive_blocks.get("Grounded architecture diagram", "")
        cited_unknown = (
            re.search(r"\b(?:unknown|unsupported|not established|unavailable)\b", diagram, re.I)
            is not None
            and (CLAIM_CITATION_RE.search(diagram) or DISAGREEMENT_CITATION_RE.search(diagram))
        )
        raw_executive = _raw_markdown_heading_bodies(
            canon_text, 2, "Executive system model"
        )
        raw_diagram = (
            _raw_markdown_heading_bodies(
                raw_executive[0], 3, "Grounded architecture diagram"
            )
            if len(raw_executive) == 1
            else []
        )
        mermaid_fences = _mermaid_fences(raw_diagram[0]) if len(raw_diagram) == 1 else []
        if len(mermaid_fences) > 1:
            rec.error(
                "CANON.draft.md Grounded architecture diagram must contain exactly one primary "
                "Mermaid fence; remove supplementary diagrams",
                category="incomplete",
            )
        elif not mermaid_fences and not cited_unknown:
            rec.error(
                "CANON.draft.md Grounded architecture diagram requires exactly one Mermaid "
                "fence or a direct ARI-cited explicit unknown",
                category="incomplete",
            )
        elif len(mermaid_fences) == 1:
            _mermaid_source_readability_gate(mermaid_fences[0], rec)

        coverage = (
            sections.get(_heading_key("Coverage, overlap, validation, and freshness"))
            or [""]
        )[0]
        grounding_matches = list(re.finditer(r"(?m)^###\s+(.+?)\s*$", coverage))
        grounding = [
            match for match in grounding_matches if match.group(1).strip() == "Grounding"
        ]
        if len(grounding) != 1:
            rec.error(
                "CANON.draft.md Coverage must contain exactly one Grounding H3 block",
                category="incomplete",
            )
        else:
            start = grounding[0].end()
            later = [match.start() for match in grounding_matches if match.start() > start]
            grounding_body = coverage[start : min(later) if later else len(coverage)].strip()
            run_id = _identifier(run, "run_id", "id") or ""
            snapshot_id = _identifier(snapshot, "snapshot_id", "id") or ""
            lower_grounding = grounding_body.lower()
            grounding_ok = (
                bool(grounding_body)
                and run_id in grounding_body
                and snapshot_id in grounding_body
                and "status" in lower_grounding
                and re.search(r"\b(?:claims|edges|disagreements)\.jsonl\b", grounding_body)
                is not None
                and re.search(r"\b(?:stale|staleness|regenerat\w*)\b", lower_grounding)
                is not None
            )
            if not grounding_ok:
                rec.error(
                    "CANON.draft.md Grounding must bind run, snapshot, status, ledger path, and staleness/regeneration rule",
                    category="incomplete",
                )

    status_body = (sections.get(_heading_key("Canon status")) or [""])[0]
    topology_value = run.get("topology")
    topology_name = (
        topology_value.strip()
        if isinstance(topology_value, str)
        else _identifier(topology_value, "mode", "name")
        if isinstance(topology_value, dict)
        else None
    )
    expected_status_values = {
        "run id": _identifier(run, "run_id", "id"),
        "snapshot id": _identifier(snapshot, "snapshot_id", "id"),
        "profile": _identifier(run, "profile"),
        "topology": topology_name,
        "discovery universe": _identifier(run, "universe_id") or _identifier(snapshot, "universe_id"),
    }
    status_lower = status_body.lower()
    for label, expected in expected_status_values.items():
        if label not in status_lower or (expected and expected not in status_body):
            rec.error(f"CANON.draft.md status block is missing current {label}", category="incomplete")
    if "freshness" not in status_lower:
        rec.error("CANON.draft.md status block is missing closing freshness", category="incomplete")
    if survey_profile:
        status_match = re.search(
            r"(?im)^\s*[-*]?\s*ARI status\s*:\s*`?([^`\n]+)", status_body
        )
        declared = _heading_key(status_match.group(1)) if status_match else ""
        if declared != "draft":
            rec.error(
                f"Survey CANON.draft.md must declare ARI status DRAFT, got {declared!r}",
                category="incomplete",
            )

    coverage_body = (sections.get(_heading_key("Coverage, overlap, validation, and freshness")) or [""])[0].lower()
    count_dimensions = (
        "disposition",
        "examination",
        "overlap",
        "boundary",
        "evidence",
        "validation",
        "citation",
        "saturation",
        "freshness",
    )
    reported_counts: dict[str, dict[str, int]] = {}
    for dimension in count_dimensions:
        if dimension not in coverage_body:
            rec.error(f"CANON.draft.md coverage surface omits {dimension}", category="incomplete")
            continue
        match = re.search(rf"(?im)^\s*[-*]?\s*{re.escape(dimension)}\b[^\n]*?(\d+)\s*/\s*(\d+)", coverage_body)
        if not match:
            rec.error(
                f"CANON.draft.md coverage surface must report {dimension} as integer numerator/denominator",
                category="incomplete",
            )
        else:
            reported_counts[dimension] = {
                "numerator": int(match.group(1)),
                "denominator": int(match.group(2)),
            }
    if "numerator" not in coverage_body or "denominator" not in coverage_body:
        rec.error("CANON.draft.md coverage surface must name integer numerators and denominators", category="incomplete")

    lowered = visible_canon.lower()
    for phrase in ("absolute truth", "fully understood", "proven safe", "100% complete"):
        if phrase in lowered:
            rec.error(f"CANON.draft.md uses prohibited unbounded assertion {phrase!r}", category="incomplete")
    return {
        "required_surfaces": len(CANON_SURFACE_HEADINGS),
        "present_surfaces": present,
        "reported_counts": reported_counts,
    }


def _canon_surface_gate(
    run_dir: Path,
    canon_text: str,
    run: Mapping[str, Any],
    scope: Mapping[str, Any],
    sections_doc: Mapping[str, Any],
    claims: Mapping[str, Mapping[str, Any]],
    disagreements: Mapping[str, Mapping[str, Any]],
    unresolved_disagreement_ids: set[str],
    evidence: Mapping[str, Mapping[str, Any]],
    full_profile: bool,
    rec: _Recorder,
) -> dict[str, int]:
    """Bind every required canon chapter to exact, admissible semantic support."""

    if not full_profile:
        return {"required": len(CANON_SURFACE_HEADINGS), "resolved": 0}
    raw_ledger = sections_doc.get("canon_surfaces")
    if not isinstance(raw_ledger, list):
        rec.error("sections.json: canon_surfaces must be an exact per-surface array", category="incomplete")
        raw_ledger = []

    visible = _visible_markdown(canon_text)
    matches = list(re.finditer(r"(?m)^##\s+(.+?)\s*$", visible))
    bodies: dict[str, str] = {}
    for index, match in enumerate(matches):
        heading_key = _heading_key(match.group(1))
        body_end = matches[index + 1].start() if index + 1 < len(matches) else len(visible)
        bodies[heading_key] = visible[match.end():body_end].strip()

    records: dict[str, Mapping[str, Any]] = {}
    for index, record in enumerate(raw_ledger):
        if not isinstance(record, Mapping):
            rec.error(f"sections.json: canon_surfaces[{index}] must be an object", category="incomplete")
            continue
        surface_id = _identifier(record, "surface_id", "id")
        heading = _identifier(record, "heading", "surface")
        if surface_id not in CANON_SURFACE_IDS:
            rec.error(f"sections.json: canon surface has unknown surface_id {surface_id!r}", category="incomplete")
            continue
        expected_heading = CANON_SURFACE_IDS[surface_id]
        if heading != expected_heading:
            rec.error(
                f"canon surface {surface_id!r} heading {heading!r} does not equal {expected_heading!r}",
                category="incomplete",
            )
        if surface_id in records:
            rec.error(f"sections.json: duplicate canon surface {surface_id!r}", category="incomplete")
            continue
        records[surface_id] = record

    expected_ids = set(CANON_SURFACE_IDS)
    for surface_id in sorted(expected_ids - set(records)):
        rec.error(f"sections.json: missing canon surface disposition {surface_id!r}", category="incomplete")

    # Claims and disagreements must declare the exact chapters to which their
    # semantics apply; a citation cannot become relevant merely by being copied.
    for kind, ledger in (("claim", claims), ("disagreement", disagreements)):
        for record_id, record in ledger.items():
            raw_surface_ids = record.get("surface_ids")
            if not isinstance(raw_surface_ids, list) or not raw_surface_ids or not all(
                isinstance(value, str) and value for value in raw_surface_ids
            ):
                rec.error(f"{kind} {record_id}: surface_ids must be a non-empty array", category="incomplete")
                continue
            if len(raw_surface_ids) != len(set(raw_surface_ids)):
                rec.error(f"{kind} {record_id}: surface_ids contains duplicates", category="incomplete")
            unknown = sorted(set(raw_surface_ids) - expected_ids)
            if unknown:
                rec.error(f"{kind} {record_id}: surface_ids names unknown surfaces {unknown!r}", category="incomplete")

    resolved = 0
    validator_surface_ids = {
        _canon_surface_id(heading) for heading in CANON_VALIDATOR_DERIVED_SURFACES
    }
    for surface_id in sorted(expected_ids):
        record = records.get(surface_id)
        if record is None:
            continue
        heading = CANON_SURFACE_IDS[surface_id]
        body = bodies.get(_heading_key(heading), "")
        body_claim_ids = set(CLAIM_CITATION_RE.findall(body))
        body_disagreement_ids = set(DISAGREEMENT_CITATION_RE.findall(body))
        state = (_identifier(record, "state", "disposition") or "").upper()
        raw_claim_ids = record.get("claim_ids", [])
        raw_disagreement_ids = record.get("disagreement_ids", [])
        claim_ids = (
            list(raw_claim_ids)
            if isinstance(raw_claim_ids, list)
            and all(isinstance(value, str) and value for value in raw_claim_ids)
            else []
        )
        disagreement_ids = (
            list(raw_disagreement_ids)
            if isinstance(raw_disagreement_ids, list)
            and all(isinstance(value, str) and value for value in raw_disagreement_ids)
            else []
        )
        if claim_ids != raw_claim_ids or len(claim_ids) != len(set(claim_ids)):
            rec.error(f"canon surface {surface_id}: claim_ids must be a unique id array", category="incomplete")
        if disagreement_ids != raw_disagreement_ids or len(disagreement_ids) != len(set(disagreement_ids)):
            rec.error(
                f"canon surface {surface_id}: disagreement_ids must be a unique id array",
                category="incomplete",
            )
        record_ok = True
        if state == "VALIDATOR_DERIVED":
            if surface_id not in validator_surface_ids or claim_ids or disagreement_ids:
                rec.error(
                    f"canon surface {surface_id}: VALIDATOR_DERIVED is not allowed here or carries semantic refs",
                    category="incomplete",
                )
                record_ok = False
            elif heading == "Scope, permissions, and limitations":
                try:
                    scope_sha256 = _sha256_file(run_dir / "scope.json")
                except OSError:
                    scope_sha256 = None
                expected_body = (
                    _scope_surface_markdown(scope, scope_sha256)
                    if scope_sha256 is not None
                    else None
                )
                if (
                    scope_sha256 is None
                    or _identifier(record, "scope_sha256") != scope_sha256
                    or _identifier(record, "scope_summary_sha256")
                    != _scope_surface_summary_digest(scope)
                    or body.strip() != expected_body
                ):
                    rec.error(
                        f"canon surface {surface_id}: validator-derived scope prose/custody does not exactly bind scope.json",
                        category="incomplete",
                    )
                    record_ok = False
            elif heading == "Change report":
                first_run = (
                    (_identifier(run, "profile") or "").lower() != "incremental"
                    and _identifier(run, "baseline_snapshot_id")
                    == _identifier(run, "current_snapshot_id")
                    and not isinstance(run.get("incremental"), Mapping)
                )
                if not first_run or _heading_key(body) != "no prior canon baseline":
                    rec.error(
                        f"canon surface {surface_id}: validator-derived change report is valid only for the exact first-run marker",
                        category="incomplete",
                    )
                    record_ok = False
        elif state in {"SUPPORTED", "NOT_APPLICABLE"}:
            if not claim_ids or disagreement_ids:
                rec.error(
                    f"canon surface {surface_id}: {state} requires claim_ids and no disagreement_ids",
                    category="incomplete",
                )
                record_ok = False
            for claim_id in claim_ids:
                claim = claims.get(claim_id)
                if claim is None or claim.get("__gate_valid__") is not True or claim.get("material") is False:
                    rec.error(
                        f"canon surface {surface_id}: claim {claim_id!r} is missing, non-material, or fails its evidence gate",
                        category="incomplete",
                    )
                    record_ok = False
                    continue
                if surface_id not in set(claim.get("surface_ids", [])):
                    rec.error(
                        f"canon surface {surface_id}: claim {claim_id!r} does not declare this exact surface",
                        category="incomplete",
                    )
                    record_ok = False
                if claim_id not in body_claim_ids:
                    rec.error(
                        f"CANON.draft.md surface {heading!r} does not cite its ledger claim {claim_id!r}",
                        category="incomplete",
                    )
                    record_ok = False
                if state == "NOT_APPLICABLE":
                    negative_receipts = [
                        evidence.get(evidence_id)
                        for evidence_id in _reference_values(claim, (), ("evidence_ids",))
                    ]
                    if not any(
                        receipt is not None
                        and receipt.get("__valid__") is True
                        and _evidence_kind(receipt) == "negative_search"
                        for receipt in negative_receipts
                    ):
                        rec.error(
                            f"canon surface {surface_id}: NOT_APPLICABLE requires a current negative_search receipt",
                            category="incomplete",
                        )
                        record_ok = False
            if state == "NOT_APPLICABLE" and not _identifier(record, "reason", "rationale"):
                rec.error(f"canon surface {surface_id}: NOT_APPLICABLE requires a reason", category="incomplete")
                record_ok = False
        elif state in {"UNKNOWN", "DISPUTED"}:
            if not disagreement_ids:
                rec.error(f"canon surface {surface_id}: {state} requires disagreement_ids", category="incomplete")
                record_ok = False
            competing_surface_claim_ids: set[str] = set()
            for disagreement_id in disagreement_ids:
                disagreement = disagreements.get(disagreement_id)
                if disagreement is None or disagreement_id not in unresolved_disagreement_ids:
                    rec.error(
                        f"canon surface {surface_id}: disagreement {disagreement_id!r} is missing or not unresolved",
                        category="incomplete",
                    )
                    record_ok = False
                    continue
                competing_surface_claim_ids.update(
                    _reference_values(
                        disagreement,
                        ("claim_id",),
                        ("claim_ids", "competing_claim_ids"),
                    )
                )
                if surface_id not in set(disagreement.get("surface_ids", [])):
                    rec.error(
                        f"canon surface {surface_id}: disagreement {disagreement_id!r} does not declare this exact surface",
                        category="incomplete",
                    )
                    record_ok = False
                if disagreement_id not in body_disagreement_ids:
                    rec.error(
                        f"CANON.draft.md surface {heading!r} does not cite its ledger disagreement {disagreement_id!r}",
                        category="incomplete",
                    )
                    record_ok = False
            for claim_id in claim_ids:
                claim = claims.get(claim_id)
                if (
                    claim is None
                    or claim.get("__gate_valid__") is not True
                    or claim.get("material") is False
                    or claim_id not in competing_surface_claim_ids
                ):
                    rec.error(
                        f"canon surface {surface_id}: disputed/unknown claim {claim_id!r} is not a current material competing side",
                        category="incomplete",
                    )
                    record_ok = False
                    continue
                if surface_id not in set(claim.get("surface_ids", [])):
                    rec.error(
                        f"canon surface {surface_id}: claim {claim_id!r} does not declare this exact surface",
                        category="incomplete",
                    )
                    record_ok = False
                if claim_id not in body_claim_ids:
                    rec.error(
                        f"CANON.draft.md surface {heading!r} does not cite its ledger claim {claim_id!r}",
                        category="incomplete",
                    )
                    record_ok = False
            if not _identifier(record, "reason", "rationale"):
                rec.error(f"canon surface {surface_id}: {state} requires a reason", category="incomplete")
                record_ok = False
        else:
            rec.error(f"canon surface {surface_id}: unsupported disposition {state!r}", category="incomplete")
            record_ok = False

        allowed_claim_ids = set(claim_ids)
        allowed_disagreement_ids = set(disagreement_ids)
        for claim_id in sorted(body_claim_ids - allowed_claim_ids):
            rec.error(
                f"CANON.draft.md surface {heading!r} cites claim {claim_id!r} outside its surface ledger",
                category="incomplete",
            )
            record_ok = False
        for disagreement_id in sorted(body_disagreement_ids - allowed_disagreement_ids):
            rec.error(
                f"CANON.draft.md surface {heading!r} cites disagreement {disagreement_id!r} outside its surface ledger",
                category="incomplete",
            )
            record_ok = False
        if record_ok:
            resolved += 1
    return {"required": len(expected_ids), "resolved": resolved}


def _policy_present(run: Mapping[str, Any], scope: Mapping[str, Any], names: Sequence[str]) -> bool:
    for container in (scope, run):
        for name in names:
            value = container.get(name)
            if isinstance(value, dict) and value and value.get("recorded") is not False:
                return True
    return False


def _readiness_gate(
    run_dir: Path,
    run: Mapping[str, Any],
    scope: Mapping[str, Any],
    snapshot: Mapping[str, Any],
    live_inventory: Mapping[str, Any],
    full_profile: bool,
    rec: _Recorder,
) -> dict[str, Any]:
    """Require the explicit, hash-bound author-to-validator handoff."""

    state = _identifier(run, "state")
    status = _identifier(run, "status")
    exact_ready = state == "READY_FOR_VALIDATION" and status == "READY_FOR_VALIDATION"
    if state != status:
        rec.error(
            f"run.json: state/status lifecycle markers disagree ({state!r} != {status!r})",
            category="incomplete",
        )
    if full_profile and not exact_ready:
        rec.error(
            "run.json: current closure requires exact state=status=READY_FOR_VALIDATION from ari_run.py ready",
            category="incomplete",
        )
    if not full_profile:
        return {"required": False, "exact_ready": exact_ready, "custody_bound": False}

    current_snapshot_id = _identifier(run, "current_snapshot_id")
    snapshot_id = _identifier(snapshot, "snapshot_id", "id")
    ready_snapshot_id = _identifier(run, "ready_snapshot_id")
    custody_ok = True
    if not current_snapshot_id or ready_snapshot_id != current_snapshot_id or snapshot_id != current_snapshot_id:
        rec.error(
            "run.json: readiness snapshot marker does not bind the exact current snapshot",
            category="stale",
        )
        custody_ok = False

    readiness = run.get("readiness")
    if not isinstance(readiness, Mapping):
        rec.error("run.json: readiness custody object is required", category="incomplete")
        readiness = {}
        custody_ok = False
    try:
        scope_sha256 = _sha256_file(run_dir / "scope.json")
        snapshot_sha256 = _sha256_file(run_dir / "snapshot.json")
    except OSError as exc:
        rec.error(f"run.json: cannot verify readiness artifact hashes: {exc}")
        scope_sha256 = snapshot_sha256 = None
        custody_ok = False
    expected_pairs = (
        ("scope_sha256", scope_sha256),
        ("snapshot_id", current_snapshot_id),
        ("snapshot_sha256", snapshot_sha256),
        ("live_inventory_id", _identifier(live_inventory, "inventory_id")),
        ("live_universe_id", _identifier(live_inventory, "universe_id")),
    )
    for field, expected in expected_pairs:
        actual = _identifier(readiness, field)
        if expected is None or actual != expected:
            rec.error(
                f"run.json: readiness.{field} {actual!r} does not bind current custody {expected!r}",
                category="stale",
            )
            custody_ok = False
    if _identifier(readiness, "author_assertion") != (
        "artifacts are submitted for strict validation; this is not closure"
    ):
        rec.error("run.json: readiness author_assertion is missing or altered", category="incomplete")
        custody_ok = False

    ready_at_raw = _identifier(run, "ready_at")
    verified_at_raw = _identifier(readiness, "verified_at")
    ready_at = _parse_time(ready_at_raw) if ready_at_raw else None
    if (
        not ready_at_raw
        or ready_at_raw != verified_at_raw
        or ready_at is None
    ):
        rec.error("run.json: ready_at/readiness.verified_at must be one matching RFC3339 instant", category="incomplete")
        custody_ok = False
    else:
        now = _datetime.datetime.now(_datetime.timezone.utc)
        snapshot_captured = _parse_time(_identifier(snapshot, "captured_at") or "")
        if ready_at > now + _datetime.timedelta(minutes=5):
            rec.error("run.json: readiness timestamp is materially in the future", category="stale")
            custody_ok = False
        if snapshot_captured is not None and ready_at < snapshot_captured:
            rec.error("run.json: readiness predates the bound snapshot", category="stale")
            custody_ok = False
        updated_at_raw = _identifier(run, "updated_at")
        if updated_at_raw and updated_at_raw != ready_at_raw:
            rec.error("run.json: updated_at does not equal the latest ready handoff", category="incomplete")
            custody_ok = False

    try:
        submission_index = submission_tree_index(run_dir, scope)
        submission_sha256 = submission_tree_digest(submission_index)
    except (OSError, ValueError) as exc:
        rec.error(f"run.json: cannot verify authored submission custody: {exc}")
        submission_index = {}
        submission_sha256 = None
        custody_ok = False
    recorded_submission = _identifier(readiness, "submission_sha256")
    recorded_count = readiness.get("submission_file_count")
    if recorded_submission != submission_sha256:
        rec.error(
            "run.json: readiness submission_sha256 does not bind the current authored artifacts; invoke ari_run.py ready again",
            category="stale",
        )
        custody_ok = False
    if (
        not isinstance(recorded_count, int)
        or isinstance(recorded_count, bool)
        or recorded_count != len(submission_index)
    ):
        rec.error("run.json: readiness submission_file_count does not bind the current authored artifacts", category="stale")
        custody_ok = False

    staleness = run.get("analysis_staleness")
    if not isinstance(staleness, Mapping):
        rec.error("run.json: analysis_staleness is required at readiness", category="stale")
        custody_ok = False
    else:
        if staleness.get("stale") is not False:
            rec.error("run.json: analysis remains stale; re-author then invoke ari_run.py ready", category="stale")
            custody_ok = False
        if (
            _identifier(staleness, "basis_snapshot_id") != current_snapshot_id
            or _identifier(staleness, "current_snapshot_id") != current_snapshot_id
        ):
            rec.error("run.json: analysis_staleness does not bind the ready snapshot", category="stale")
            custody_ok = False
    return {"required": True, "exact_ready": exact_ready, "custody_bound": custody_ok}


def _methodology_update_gate(
    run_dir: Path,
    run: Mapping[str, Any],
    full_profile: bool,
    rec: _Recorder,
) -> dict[str, Any]:
    methodology = run.get("methodology")
    if not isinstance(methodology, dict):
        if full_profile:
            rec.error("run.json: methodology provenance is required for closure", category="incomplete")
        return {
            "managed_install": None,
            "status": None,
            "decision": None,
            "preflight_bound": False,
            "execution_custody_bound": False,
        }
    execution_custody_bound = False
    recorded_execution_custody = methodology.get("execution_custody")
    if not isinstance(recorded_execution_custody, Mapping):
        if full_profile:
            rec.error(
                "run.json: methodology.execution_custody is required for closure",
                category="incomplete",
            )
    else:
        try:
            current_execution_custody = execution_custody(
                Path(__file__).resolve().parent.parent
            )
        except ExecutionCustodyError as exc:
            rec.error(
                f"current ARI execution payload custody cannot be recomputed: {exc}",
                category="stale",
            )
        else:
            if dict(recorded_execution_custody) != current_execution_custody:
                rec.error(
                    "current ARI execution payload/install custody differs from run start; "
                    "restart under the currently loaded skill",
                    category="stale",
                )
            else:
                execution_custody_bound = True
    managed = methodology.get("managed_install")
    if not isinstance(managed, bool):
        rec.error("run.json: methodology.managed_install must be boolean", category="incomplete")
    awareness = methodology.get("update_awareness")
    if not isinstance(awareness, dict):
        rec.error("run.json: methodology.update_awareness is required", category="incomplete")
        return {
            "managed_install": managed,
            "status": None,
            "decision": None,
            "preflight_bound": False,
            "execution_custody_bound": execution_custody_bound,
        }
    status = (_identifier(awareness, "status") or "").lower()
    decision = (_identifier(awareness, "decision") or "").lower()
    basis = (_identifier(awareness, "basis") or "").lower()
    receipt_bound = False
    valid_statuses = {
        "unmanaged",
        "not_checked",
        "up_to_date",
        "update_available",
        "local_changed",
        "local_source_dirty",
        "provenance_mismatch",
        "error",
    }
    valid_decisions = {
        "not_applicable",
        "continue_without_update",
        "deferred",
        "auto_updated_reloaded_before_run",
    }
    if status not in valid_statuses or decision not in valid_decisions:
        rec.error("run.json: methodology update status/decision is unsupported", category="incomplete")
    receipt = awareness.get("receipt")
    if basis == "verified_preflight_receipt":
        if not isinstance(receipt, Mapping):
            rec.error(
                "run.json: verified update preflight has no receipt artifact reference",
                category="incomplete",
            )
        elif _identifier(receipt, "path") != "declared/update-preflight.json":
            rec.error(
                "run.json: update preflight receipt must use declared/update-preflight.json",
                category="incomplete",
            )
        elif _identifier(receipt, "schema") != "ari.update-preflight.v1":
            rec.error(
                "run.json: update preflight receipt schema is unsupported",
                category="incomplete",
            )
        elif _validate_run_artifact(run_dir, receipt, "update preflight receipt", rec):
            receipt_path = run_dir / "declared" / "update-preflight.json"
            try:
                before = os.lstat(receipt_path)
                if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
                    raise OSError("receipt is not a physical regular file")
                with receipt_path.open("r", encoding="utf-8") as handle:
                    receipt_document = json.load(handle)
                after = os.lstat(receipt_path)
                before_identity = (
                    before.st_dev,
                    before.st_ino,
                    before.st_size,
                    before.st_mtime_ns,
                    before.st_ctime_ns,
                )
                after_identity = (
                    after.st_dev,
                    after.st_ino,
                    after.st_size,
                    after.st_mtime_ns,
                    after.st_ctime_ns,
                )
                if before_identity != after_identity:
                    raise OSError("receipt changed while being validated")
            except (OSError, UnicodeError, json.JSONDecodeError) as exc:
                rec.error(
                    f"update preflight receipt cannot be verified: {exc}",
                    category="incomplete",
                )
            else:
                receipt_result = (
                    receipt_document.get("result")
                    if isinstance(receipt_document, Mapping)
                    else None
                )
                receipt_network = (
                    receipt_document.get("network")
                    if isinstance(receipt_document, Mapping)
                    else None
                )
                coherent = True
                if (
                    not isinstance(receipt_document, Mapping)
                    or receipt_document.get("schema") != "ari.update-preflight.v1"
                ):
                    rec.error("update preflight receipt schema mismatch", category="incomplete")
                    coherent = False
                if not isinstance(receipt_result, Mapping) or receipt_result.get("status") != status:
                    rec.error(
                        "run.json update status does not match the bound preflight receipt",
                        category="incomplete",
                    )
                    coherent = False
                if receipt_document.get("checked_at") != awareness.get("checked_at"):
                    rec.error(
                        "run.json update checked_at does not match the bound preflight receipt",
                        category="incomplete",
                    )
                    coherent = False
                if receipt_document.get("mode") != awareness.get("mode"):
                    rec.error(
                        "run.json update mode does not match the bound preflight receipt",
                        category="incomplete",
                    )
                    coherent = False
                if (
                    not isinstance(receipt_network, Mapping)
                    or receipt_network.get("used") != awareness.get("network_used")
                    or receipt_network.get("freshness")
                    != awareness.get("network_freshness")
                ):
                    rec.error(
                        "run.json update network state does not match the bound preflight receipt",
                        category="incomplete",
                    )
                    coherent = False
                receipt_sha = _identifier(receipt, "sha256")
                if awareness.get("receipt_sha256") != receipt_sha:
                    rec.error(
                        "run.json update receipt digest aliases disagree",
                        category="incomplete",
                    )
                    coherent = False
                receipt_bound = coherent
    if managed is False:
        if status != "unmanaged" or decision != "not_applicable":
            rec.error("unmanaged methodology requires status=unmanaged and decision=not_applicable", category="incomplete")
    elif managed is True:
        if basis != "verified_preflight_receipt" or not receipt_bound:
            rec.error(
                "managed closure requires a verified, hash-bound update preflight receipt",
                category="incomplete",
            )
        if status == "not_checked":
            rec.error("managed methodology update status is not_checked", category="incomplete")
        elif status == "unmanaged" or decision == "not_applicable":
            rec.error("managed methodology has contradictory unmanaged update metadata", category="incomplete")
        elif status == "up_to_date":
            if decision not in {"continue_without_update", "auto_updated_reloaded_before_run"}:
                rec.error("up_to_date methodology has a contradictory update decision", category="incomplete")
        else:
            if decision not in {"continue_without_update", "deferred"}:
                rec.error("non-current methodology status has a contradictory update decision", category="incomplete")
            rec.qualify(f"ARI methodology update preflight was not current: status={status}, decision={decision}")
    return {
        "managed_install": managed,
        "status": status or None,
        "decision": decision or None,
        "preflight_bound": receipt_bound if managed is True else status == "unmanaged",
        "execution_custody_bound": execution_custody_bound,
    }


def _scenario_counts(
    run: Mapping[str, Any],
    sections: Mapping[str, Any],
    scope: Mapping[str, Any],
    evidence: Mapping[str, Mapping[str, Any]],
    snapshot_id: str | None,
    rec: _Recorder,
) -> dict[str, Any]:
    plan: Any = None
    for container in (run, sections):
        for name in ("validation_plan", "validation_scenarios", "validation"):
            if name in container:
                plan = container[name]
                break
        if plan is not None:
            break
    if not isinstance(plan, dict):
        rec.error("authorized validation scenarios/results are not recorded as a machine object", category="incomplete")
        return {"planned_authorized": 0, "completed_authorized": 0, "explicit": 0, "observed_unit_ids": []}
    for asserted in (
        "planned_authorized",
        "authorized_planned",
        "completed_authorized",
        "authorized_completed",
    ):
        if asserted in plan:
            rec.error(
                f"validation plan must not assert {asserted}; counts are derived from unique scenario/result records",
                category="incomplete",
            )
    scenarios = plan.get("scenarios")
    results = plan.get("results")
    if not isinstance(scenarios, list) or not isinstance(results, list):
        rec.error("validation plan requires scenarios and results arrays", category="incomplete")
        return {"planned_authorized": 0, "completed_authorized": 0, "explicit": 0, "observed_unit_ids": []}
    action_policy = scope.get("action_policy") if isinstance(scope.get("action_policy"), dict) else {}
    section_units: dict[str, set[str]] = {}
    for section in _list_field(sections, ("sections",)):
        if not isinstance(section, dict):
            continue
        section_id = _identifier(section, "id", "section_id")
        if section_id:
            section_units[section_id] = {
                value
                for raw in _list_field(section, ("item_ids", "inventory_items", "owns"))
                if (value := raw if isinstance(raw, str) else _identifier(raw, "id", "item_id") if isinstance(raw, dict) else None)
                is not None
            }
    authorized: dict[str, Mapping[str, Any]] = {}
    seen_scenarios: set[str] = set()
    for index, scenario in enumerate(scenarios):
        if not isinstance(scenario, dict):
            rec.error(f"validation scenario {index} must be an object", category="incomplete")
            continue
        scenario_id = _identifier(scenario, "id", "scenario_id")
        if not scenario_id or not SCENARIO_ID_RE.fullmatch(scenario_id):
            rec.error(f"validation scenario {index} has invalid ARI-SC-* id", category="incomplete")
            continue
        if scenario_id in seen_scenarios:
            rec.error(f"duplicate validation scenario id {scenario_id!r}", category="incomplete")
            continue
        seen_scenarios.add(scenario_id)
        if not isinstance(scenario.get("authorized"), bool):
            rec.error(f"validation scenario {scenario_id} requires explicit authorized boolean", category="incomplete")
            continue
        if scenario.get("authorized") is not True:
            continue
        valid = True
        if _identifier(scenario, "snapshot_id") != snapshot_id:
            rec.error(f"validation scenario {scenario_id} does not bind the closing snapshot", category="stale")
            valid = False
        section_id = _identifier(scenario, "section_id")
        units = scenario.get("unit_ids")
        if section_id not in section_units:
            rec.error(f"validation scenario {scenario_id} names unknown section {section_id!r}")
            valid = False
        if not isinstance(units, list) or not units or not all(isinstance(value, str) and value for value in units):
            rec.error(f"validation scenario {scenario_id} requires non-empty unit_ids")
            valid = False
        elif len(units) != len(set(units)) or section_id not in section_units or not set(units).issubset(section_units[section_id]):
            rec.error(f"validation scenario {scenario_id} unit_ids do not belong exactly to its section")
            valid = False
        classes = _action_classes(scenario)
        if not classes:
            rec.error(f"validation scenario {scenario_id} requires action_class(es)")
            valid = False
        for action_class in classes:
            if action_class not in ACTION_CLASSES or action_policy.get(action_class) is not True:
                rec.error(f"validation scenario {scenario_id} uses unauthorized action class {action_class!r}")
                valid = False
        if not _identifier(scenario, "purpose", "description", "hypothesis"):
            rec.error(f"validation scenario {scenario_id} requires a bounded purpose")
            valid = False
        if valid:
            authorized[scenario_id] = scenario

    completed_ids: set[str] = set()
    observed_unit_ids: set[str] = set()
    seen_results: set[str] = set()
    used_result_evidence: set[str] = set()
    for index, result in enumerate(results):
        if not isinstance(result, dict):
            rec.error(f"validation result {index} must be an object", category="incomplete")
            continue
        scenario_id = _identifier(result, "scenario_id", "id")
        if not scenario_id or scenario_id in seen_results:
            rec.error(f"validation result {index} has missing or duplicate scenario_id", category="incomplete")
            continue
        seen_results.add(scenario_id)
        if scenario_id not in authorized:
            rec.error(f"validation result names unknown or unauthorized scenario {scenario_id!r}")
            continue
        state = (_identifier(result, "state", "status") or "").lower()
        if state not in {"complete", "completed", "passed", "failed", "observed"}:
            rec.error(f"validation result {scenario_id} has non-terminal state {state!r}", category="incomplete")
            continue
        if _identifier(result, "snapshot_id") != snapshot_id:
            rec.error(f"validation result {scenario_id} does not bind the closing snapshot", category="stale")
            continue
        evidence_ids = result.get("evidence_ids")
        if not isinstance(evidence_ids, list) or not evidence_ids or not all(
            isinstance(value, str) and value for value in evidence_ids
        ) or len(evidence_ids) != len(set(evidence_ids)):
            rec.error(f"validation result {scenario_id} requires unique evidence_ids custody")
            continue
        receipts = [evidence.get(value) for value in evidence_ids]
        if any(
            receipt is None
            or receipt.get("__valid__") is not True
            or _evidence_kind(receipt) not in EXECUTION_EVIDENCE_KINDS
            for receipt in receipts
        ):
            rec.error(f"validation result {scenario_id} cites missing, invalid, or non-execution evidence")
            continue
        scenario = authorized[scenario_id]
        scenario_section = _identifier(scenario, "section_id")
        scenario_units = set(scenario.get("unit_ids", []))
        scenario_classes = set(_action_classes(scenario))
        covered_units: set[str] = set()
        relation_ok = True
        for evidence_id, receipt in zip(evidence_ids, receipts):
            if evidence_id in used_result_evidence:
                rec.error(
                    f"validation result {scenario_id} reuses execution evidence {evidence_id!r} across scenarios",
                    category="incomplete",
                )
                relation_ok = False
            if receipt is None:
                relation_ok = False
                continue
            if _identifier(receipt, "scenario_id") != scenario_id:
                rec.error(f"validation result {scenario_id} evidence {evidence_id} does not bind its exact scenario_id")
                relation_ok = False
            if _identifier(receipt, "section_id") != scenario_section:
                rec.error(f"validation result {scenario_id} evidence {evidence_id} does not bind its exact section_id")
                relation_ok = False
            receipt_units = receipt.get("unit_ids")
            if not isinstance(receipt_units, list) or not receipt_units or not all(
                isinstance(value, str) and value for value in receipt_units
            ) or len(receipt_units) != len(set(receipt_units)) or not set(receipt_units).issubset(scenario_units):
                rec.error(f"validation result {scenario_id} evidence {evidence_id} has inconsistent unit_ids")
                relation_ok = False
            else:
                covered_units.update(receipt_units)
            if set(_action_classes(receipt)) != scenario_classes:
                rec.error(
                    f"validation result {scenario_id} evidence {evidence_id} action_classes do not exactly match the scenario"
                )
                relation_ok = False
        if covered_units != scenario_units:
            rec.error(f"validation result {scenario_id} evidence does not cover every scenario unit")
            relation_ok = False
        if not relation_ok:
            continue
        used_result_evidence.update(evidence_ids)
        completed_ids.add(scenario_id)
        observed_unit_ids.update(scenario_units)
    planned = len(authorized)
    completed = len(completed_ids)
    if completed > planned:
        rec.error("authorized validation completed count exceeds planned count")
    elif completed < planned:
        rec.error(
            f"authorized validation scenarios are incomplete: {completed}/{planned}",
            category="incomplete",
        )
    return {
        "planned_authorized": planned,
        "completed_authorized": completed,
        "explicit": 1,
        "observed_unit_ids": sorted(observed_unit_ids),
    }


def _challenge_sweep_legacy(
    run_dir: Path,
    run: Mapping[str, Any],
    sections: Mapping[str, Any],
    known_unit_ids: set[str],
    known_edge_ids: set[str],
    full_profile: bool,
    rec: _Recorder,
) -> dict[str, Any]:
    run_id = _identifier(run, "run_id", "id")
    profile = (_identifier(run, "profile") or "").lower()
    topology_value = run.get("topology")
    run_topology = (
        topology_value.strip().lower()
        if isinstance(topology_value, str)
        else (_identifier(topology_value, "mode", "name") or "").lower()
        if isinstance(topology_value, dict)
        else ""
    )
    universe_id = _identifier(run, "universe_id") or _identifier(sections, "universe_id")
    inventory_id = _identifier(sections, "inventory_id")

    def assignment(
        value: Mapping[str, Any], label: str, expected_units: set[str]
    ) -> tuple[list[str], bool]:
        raw_ids = value.get("unit_ids")
        valid = isinstance(raw_ids, list) and all(isinstance(item, str) and item for item in raw_ids)
        unit_ids = list(raw_ids) if valid else []
        if not valid or len(unit_ids) != len(set(unit_ids)) or set(unit_ids) != expected_units:
            rec.error(f"{label} must bind every then-current input-universe unit exactly once", category="incomplete")
            valid = False
        digest = _identifier(value, "unit_digest", "unit_ids_sha256")
        if digest != _id_list_digest(unit_ids):
            rec.error(f"{label} unit_digest does not bind unit_ids", category="incomplete")
            valid = False
        return unit_ids, valid

    saturation = run.get("saturation", sections.get("saturation", {}))
    if not isinstance(saturation, dict):
        saturation = {}
    sweeps = run.get("challenge_sweeps")
    challenge: Any = None
    if isinstance(sweeps, list) and sweeps:
        expected_inputs: dict[int, set[str]] = {}
        after_units = set(known_unit_ids)
        for reverse_index in range(len(sweeps) - 1, -1, -1):
            reverse_sweep = sweeps[reverse_index]
            discovered = (
                set(reverse_sweep.get("new_unit_ids", []))
                if isinstance(reverse_sweep, dict)
                and isinstance(reverse_sweep.get("new_unit_ids"), list)
                and all(isinstance(item, str) for item in reverse_sweep.get("new_unit_ids", []))
                else set()
            )
            expected_inputs[reverse_index] = after_units - discovered
            after_units = expected_inputs[reverse_index]
        seen_ids: set[str] = set()
        last_time: _datetime.datetime | None = None
        total_yielded = 0
        total_integrated = 0
        for index, sweep in enumerate(sweeps):
            if not isinstance(sweep, dict):
                rec.error(f"run.json: challenge_sweeps[{index}] must be an object")
                continue
            sweep_id = _identifier(sweep, "id", "sweep_id")
            if not sweep_id or not CHALLENGE_ID_RE.fullmatch(sweep_id):
                rec.error(f"run.json: challenge_sweeps[{index}] has invalid ARI-CH-* id")
            else:
                if sweep_id in seen_ids:
                    rec.error(f"run.json: duplicate challenge sweep id {sweep_id!r}")
                seen_ids.add(sweep_id)
            order_raw = _identifier(sweep, "sealed_at", "captured_at", "created_at")
            order_time = _parse_time(order_raw) if order_raw else None
            if order_time is None:
                rec.error(f"run.json: challenge_sweeps[{index}] lacks an RFC3339 timestamp")
            elif last_time is not None and order_time < last_time:
                rec.error("run.json: challenge_sweeps are not in chronological order")
            if order_time is not None:
                last_time = order_time
            sweep_units, _ = assignment(
                sweep, f"challenge_sweeps[{index}]", expected_inputs[index]
            )
            units_raw = sweep.get("new_units")
            edges_raw = sweep.get("new_edges")
            integrated_raw = sweep.get("discoveries_integrated")
            counts_ok = all(
                isinstance(value, int) and not isinstance(value, bool) and value >= 0
                for value in (units_raw, edges_raw, integrated_raw)
            )
            if not counts_ok:
                rec.error(f"run.json: challenge_sweeps[{index}] has invalid discovery counts")
                continue
            yielded_here = units_raw + edges_raw
            total_yielded += yielded_here
            total_integrated += integrated_raw
            if integrated_raw > yielded_here:
                rec.error(f"run.json: challenge_sweeps[{index}] integrates more discoveries than it yielded")
            unit_ids = sweep.get("new_unit_ids")
            edge_ids = sweep.get("new_edge_ids")
            if not isinstance(unit_ids, list) or not all(isinstance(item, str) for item in unit_ids):
                rec.error(f"run.json: challenge_sweeps[{index}] requires new_unit_ids")
                unit_ids = []
            if not isinstance(edge_ids, list) or not all(isinstance(item, str) for item in edge_ids):
                rec.error(f"run.json: challenge_sweeps[{index}] requires new_edge_ids")
                edge_ids = []
            if len(unit_ids) != units_raw or len(set(unit_ids)) != len(unit_ids):
                rec.error(f"run.json: challenge_sweeps[{index}] new_unit_ids do not match new_units")
            if set(unit_ids) & set(sweep_units):
                rec.error(
                    f"run.json: challenge_sweeps[{index}] discoveries were already present in its sealed input universe"
                )
            if len(edge_ids) != edges_raw or len(set(edge_ids)) != len(edge_ids):
                rec.error(f"run.json: challenge_sweeps[{index}] new_edge_ids do not match new_edges")
            for unit_id in set(unit_ids) - known_unit_ids:
                rec.error(f"challenge discovery unit {unit_id!r} was not integrated into the final universe")
            for edge_id in set(edge_ids) - known_edge_ids:
                rec.error(f"challenge discovery edge {edge_id!r} was not integrated into the final edge ledger")
            input_universe_id = _identifier(sweep, "input_universe_id")
            resulting_universe_id = _identifier(
                sweep, "resulting_universe_id", "integrated_universe_id", "universe_id"
            )
            input_inventory_id = _identifier(sweep, "input_inventory_id")
            resulting_inventory_id = _identifier(sweep, "resulting_inventory_id")
            if not input_universe_id or not resulting_universe_id:
                rec.error(f"run.json: challenge_sweeps[{index}] lacks input/resulting universe IDs")
            if not input_inventory_id or not resulting_inventory_id:
                rec.error(f"run.json: challenge_sweeps[{index}] lacks input/resulting inventory IDs")
            if index:
                previous = sweeps[index - 1] if isinstance(sweeps[index - 1], dict) else {}
                if input_universe_id != _identifier(
                    previous, "resulting_universe_id", "integrated_universe_id", "universe_id"
                ):
                    rec.error("run.json: challenge sweep universe revision chain is broken")
                if input_inventory_id != _identifier(previous, "resulting_inventory_id"):
                    rec.error("run.json: challenge sweep inventory revision chain is broken")
            if index < len(sweeps) - 1:
                if integrated_raw != yielded_here:
                    rec.error(
                        f"run.json: challenge_sweeps[{index}] has unintegrated discoveries",
                        category="incomplete",
                    )
                if yielded_here and not resulting_universe_id:
                    rec.error(
                        f"run.json: challenge_sweeps[{index}] lacks resulting universe custody",
                        category="incomplete",
                    )
                historical_examiner = _identifier(sweep, "examiner_id", "examiner") or ""
                historical_id = sweep_id or f"<invalid-challenge-{index}>"
                for artifact_kind, ref_getter, root_name in (
                    ("report", _report_ref, "reports"),
                    ("packet", _packet_ref, "packets"),
                ):
                    artifact_path, artifact_hash = ref_getter(sweep)
                    artifact_ok = bool(
                        artifact_path
                        and artifact_hash
                        and SHA256_RE.fullmatch(artifact_hash)
                        and _validate_run_artifact(
                            run_dir,
                            {"path": artifact_path, "sha256": artifact_hash},
                            f"challenge_sweeps[{index}] {artifact_kind}",
                            rec,
                        )
                    )
                    resolved = (
                        _safe_relative(
                            run_dir,
                            artifact_path,
                            f"challenge_sweeps[{index}] {artifact_kind}",
                            rec,
                        )
                        if artifact_path
                        else None
                    )
                    if resolved is None or not _is_within(resolved, (run_dir / root_name).resolve()):
                        rec.error(f"challenge_sweeps[{index}] {artifact_kind} is outside {root_name}/")
                        artifact_ok = False
                    if artifact_ok and resolved is not None:
                        _validate_examiner_markdown(
                            resolved,
                            artifact_kind=artifact_kind,
                            pass_id=historical_id,
                            run_id=run_id,
                            snapshot_id=_identifier(run, "current_snapshot_id"),
                            profile=profile,
                            topology=run_topology,
                            universe_id=input_universe_id,
                            inventory_id=input_inventory_id,
                            section_id="ARI-ALL",
                            examiner_id=historical_examiner,
                            context_id=_identifier(sweep, "context_id", "context_fingerprint") or "",
                            model_identity=_identifier(sweep, "model_identity", "model", "model_id") or "",
                            lane="challenge",
                            unit_ids=sweep_units,
                            rec=rec,
                        )
                for field_name in ("context_id", "model_identity", "topology", "snapshot_id"):
                    if not _identifier(sweep, field_name):
                        rec.error(f"challenge_sweeps[{index}] lacks {field_name}", category="incomplete")
        challenge = sweeps[-1] if isinstance(sweeps[-1], dict) else None
    elif sweeps is not None and not isinstance(sweeps, list):
        rec.error("run.json: challenge_sweeps must be an array")
        total_yielded = total_integrated = 0
    else:
        total_yielded = total_integrated = 0
    if challenge is None:
        challenge = saturation.get(
            "final_challenge",
            run.get("final_challenge", sections.get("final_challenge", run.get("challenge_sweep"))),
        )
    if not isinstance(challenge, dict):
        if full_profile:
            rec.error("final independent challenge sweep is not recorded", category="incomplete")
        return {
            "discoveries_yielded": 0,
            "discoveries_integrated": 0,
            "new_units": 0,
            "new_edges": 0,
            "zero_yield": False,
            "sealed": False,
            "methods": [],
        }
    sealed = challenge.get("sealed") is True or bool(_identifier(challenge, "sealed_at"))
    challenge_id = _identifier(challenge, "id", "sweep_id") or "<invalid-challenge>"
    sealed_at_raw = _identifier(challenge, "sealed_at")
    sealed_at_ok = bool(sealed_at_raw and _parse_time(sealed_at_raw) is not None)
    examiner = _identifier(challenge, "examiner_id", "examiner")
    context_id = _identifier(challenge, "context_id", "context_fingerprint")
    model_identity = _identifier(challenge, "model_identity", "model", "model_id")
    challenge_topology = (_identifier(challenge, "topology") or "").lower()
    challenge_units, challenge_units_ok = assignment(
        challenge, "final challenge sweep", set(known_unit_ids)
    )
    section_examiners = {
        pass_examiner
        for section in _list_field(sections, ("sections",))
        if isinstance(section, dict)
        for pass_record in _list_field(section, ("passes", "examinations"))
        if isinstance(pass_record, dict)
        if (pass_examiner := _identifier(pass_record, "examiner_id", "examiner", "agent")) is not None
    }
    section_contexts = {
        pass_context
        for section in _list_field(sections, ("sections",))
        if isinstance(section, dict)
        for pass_record in _list_field(section, ("passes", "examinations"))
        if isinstance(pass_record, dict)
        if (pass_context := _identifier(pass_record, "context_id", "context_fingerprint")) is not None
    }
    independence = challenge.get("independence", challenge.get("independent"))
    independent = independence is True or (
        isinstance(independence, str)
        and independence.lower() in {"independent", "independent-context", "isolated", "cross-model"}
    )
    methods = challenge.get("methods", [])
    methods_ok = (
        isinstance(methods, list)
        and len(methods) >= 2
        and all(isinstance(item, str) and item for item in methods)
        and len(methods) == len(set(methods))
    )
    raw_units = challenge.get("new_units")
    raw_edges = challenge.get("new_edges")
    new_units = raw_units if isinstance(raw_units, int) and not isinstance(raw_units, bool) else -1
    new_edges = raw_edges if isinstance(raw_edges, int) and not isinstance(raw_edges, bool) else -1
    report_path, report_hash = _report_ref(challenge)
    report_ok = False
    if report_path and report_hash:
        report_ok = _validate_run_artifact(
            run_dir, {"path": report_path, "sha256": report_hash}, "final challenge report", rec
        )
        resolved_report = _safe_relative(run_dir, report_path, "final challenge report", rec)
        if resolved_report is not None and not _is_within(
            resolved_report, (run_dir / "reports").resolve()
        ):
            rec.error("final challenge report must be under reports/")
            report_ok = False
        elif resolved_report is not None and report_ok:
            report_ok = _validate_examiner_markdown(
                resolved_report,
                artifact_kind="report",
                pass_id=challenge_id,
                run_id=run_id,
                snapshot_id=_identifier(run, "current_snapshot_id"),
                profile=profile,
                topology=run_topology,
                universe_id=universe_id,
                inventory_id=inventory_id,
                section_id="ARI-ALL",
                examiner_id=examiner or "",
                context_id=context_id or "",
                model_identity=model_identity or "",
                lane="challenge",
                unit_ids=challenge_units,
                rec=rec,
            )
    else:
        rec.error("final challenge sweep lacks report path and sha256", category="incomplete")
    packet_path, packet_hash = _packet_ref(challenge)
    packet_ok = False
    if packet_path and packet_hash and SHA256_RE.fullmatch(packet_hash):
        packet_ok = _validate_run_artifact(
            run_dir, {"path": packet_path, "sha256": packet_hash}, "final challenge packet", rec
        )
        resolved_packet = _safe_relative(run_dir, packet_path, "final challenge packet", rec)
        if resolved_packet is not None and not _is_within(resolved_packet, (run_dir / "packets").resolve()):
            rec.error("final challenge packet must be under packets/")
            packet_ok = False
        elif resolved_packet is not None and packet_ok:
            packet_ok = _validate_examiner_markdown(
                resolved_packet,
                artifact_kind="packet",
                pass_id=challenge_id,
                run_id=run_id,
                snapshot_id=_identifier(run, "current_snapshot_id"),
                profile=profile,
                topology=run_topology,
                universe_id=universe_id,
                inventory_id=inventory_id,
                section_id="ARI-ALL",
                examiner_id=examiner or "",
                context_id=context_id or "",
                model_identity=model_identity or "",
                lane="challenge",
                unit_ids=challenge_units,
                rec=rec,
            )
    else:
        rec.error("final challenge sweep lacks packet path and sha256", category="incomplete")
    latest_revision = _identifier(run, "universe_revision", "universe_id") or _identifier(
        sections, "universe_revision", "universe_id"
    )
    challenge_revision = _identifier(
        challenge, "resulting_universe_id", "integrated_universe_id", "universe_revision", "universe_id"
    )
    revision_ok = latest_revision is not None and challenge_revision == latest_revision
    final_input_universe_ok = _identifier(challenge, "input_universe_id") == latest_revision
    final_inventory_ok = (
        _identifier(challenge, "input_inventory_id") == inventory_id
        and _identifier(challenge, "resulting_inventory_id") == inventory_id
    )
    challenge_snapshot = _identifier(challenge, "snapshot_id")
    snapshot_ok = bool(
        _identifier(run, "current_snapshot_id")
        and challenge_snapshot == _identifier(run, "current_snapshot_id")
    )
    if full_profile:
        missing: list[str] = []
        if not sealed:
            missing.append("sealed")
        if not sealed_at_ok:
            missing.append("RFC3339 sealed_at")
        if not examiner:
            missing.append("examiner")
        elif examiner in section_examiners:
            missing.append("examiner distinct from section lanes")
        if not independent:
            missing.append("independent lane")
        if not context_id or context_id in section_contexts:
            missing.append("distinct context_id")
        if not model_identity:
            missing.append("model_identity")
        if challenge_topology != run_topology:
            missing.append("run topology binding")
        if not methods_ok:
            missing.append("at least two distinct methods")
        if new_units != 0:
            missing.append("new_units=0")
        if new_edges != 0:
            missing.append("new_edges=0")
        if not report_ok:
            missing.append("current report custody")
        if not packet_ok:
            missing.append("current packet custody")
        if not snapshot_ok:
            missing.append("closing snapshot binding")
        if not revision_ok:
            missing.append("latest universe revision binding")
        if not final_input_universe_ok:
            missing.append("final input universe binding")
        if not final_inventory_ok:
            missing.append("final input/resulting inventory binding")
        if not challenge_units_ok:
            missing.append("full-universe unit custody")
        if missing:
            rec.error(
                "final challenge sweep does not close saturation (" + ", ".join(missing) + ")",
                category="incomplete",
            )
    yielded = max(new_units, 0) + max(new_edges, 0)
    integrated_raw = challenge.get("discoveries_integrated", saturation.get("discoveries_integrated", 0))
    integrated = integrated_raw if isinstance(integrated_raw, int) and not isinstance(integrated_raw, bool) else 0
    if integrated < 0:
        rec.error("saturation integrated-discovery numerator cannot be negative")
        integrated = 0
    elif integrated > yielded:
        rec.error("saturation integrated-discovery numerator exceeds yielded denominator")
    if not (isinstance(sweeps, list) and sweeps):
        total_yielded = yielded
        total_integrated = integrated
    return {
        "discoveries_yielded": total_yielded,
        "discoveries_integrated": total_integrated,
        "new_units": max(new_units, 0),
        "new_edges": max(new_edges, 0),
        "zero_yield": new_units == 0 and new_edges == 0,
        "sealed": sealed and report_ok,
        "methods": methods if methods_ok else [],
    }


def _challenge_sweep(
    run_dir: Path,
    run: Mapping[str, Any],
    sections: Mapping[str, Any],
    known_unit_ids: set[str],
    known_edge_ids: set[str],
    evidence: Mapping[str, Mapping[str, Any]],
    full_profile: bool,
    rec: _Recorder,
) -> dict[str, Any]:
    """Derive challenge saturation from reciprocal method receipts.

    Authored method names, zero-yield booleans, integer counts, and discovery
    arrays are compatibility assertions only.  They never create saturation.
    """

    run_id = _identifier(run, "run_id", "id")
    profile = (_identifier(run, "profile") or "").lower()
    topology_value = run.get("topology")
    run_topology = (
        topology_value.strip().lower()
        if isinstance(topology_value, str)
        else (_identifier(topology_value, "mode", "name") or "").lower()
        if isinstance(topology_value, dict)
        else ""
    )
    current_snapshot_id = _identifier(run, "current_snapshot_id")
    closing_universe_id = _identifier(run, "universe_id") or _identifier(
        sections, "universe_id"
    )
    closing_inventory_id = _identifier(sections, "inventory_id")
    sweeps = run.get("challenge_sweeps")
    if not isinstance(sweeps, list):
        if sweeps is not None:
            rec.error("run.json: challenge_sweeps must be an array")
        if full_profile:
            rec.error("final independent challenge sweep is not recorded", category="incomplete")
        return {
            "discoveries_yielded": 0,
            "discoveries_integrated": 0,
            "new_units": 0,
            "new_edges": 0,
            "zero_yield": False,
            "sealed": False,
            "methods": [],
        }
    if not sweeps:
        if full_profile:
            rec.error("final independent challenge sweep is not recorded", category="incomplete")
        return {
            "discoveries_yielded": 0,
            "discoveries_integrated": 0,
            "new_units": 0,
            "new_edges": 0,
            "zero_yield": False,
            "sealed": False,
            "methods": [],
        }

    section_examiners = {
        examiner
        for section in _list_field(sections, ("sections",))
        if isinstance(section, Mapping)
        for pass_record in _list_field(section, ("passes", "examinations"))
        if isinstance(pass_record, Mapping)
        if (examiner := _identifier(pass_record, "examiner_id", "examiner", "agent"))
        is not None
    }
    section_contexts = {
        context
        for section in _list_field(sections, ("sections",))
        if isinstance(section, Mapping)
        for pass_record in _list_field(section, ("passes", "examinations"))
        if isinstance(pass_record, Mapping)
        if (context := _identifier(pass_record, "context_id", "context_fingerprint"))
        is not None
    }

    def assigned_ids(
        sweep: Mapping[str, Any], field: str, digest_field: str, label: str
    ) -> tuple[set[str], list[str], bool]:
        raw = sweep.get(field)
        values = list(raw) if isinstance(raw, list) and all(
            isinstance(item, str) and item for item in raw
        ) else []
        valid = isinstance(raw, list) and len(values) == len(set(values))
        if not valid:
            rec.error(f"{label} requires a unique string array {field}", category="incomplete")
        if _identifier(sweep, digest_field) != _id_list_digest(values):
            rec.error(f"{label} {digest_field} does not bind {field}", category="incomplete")
            valid = False
        return set(values), values, valid

    def examiner_artifact(
        sweep: Mapping[str, Any],
        sweep_id: str,
        artifact_kind: str,
        input_units: Sequence[str],
        method_evidence_ids: Sequence[str],
    ) -> bool:
        ref_getter = _report_ref if artifact_kind == "report" else _packet_ref
        path_raw, digest = ref_getter(sweep)
        if not path_raw or not digest or not SHA256_RE.fullmatch(digest):
            rec.error(
                f"challenge {sweep_id} lacks {artifact_kind} path and sha256",
                category="incomplete",
            )
            return False
        valid = _validate_run_artifact(
            run_dir,
            {"path": path_raw, "sha256": digest},
            f"challenge {sweep_id} {artifact_kind}",
            rec,
        )
        resolved = _safe_relative(
            run_dir, path_raw, f"challenge {sweep_id} {artifact_kind}", rec
        )
        root_name = "reports" if artifact_kind == "report" else "packets"
        if resolved is None or not _is_within(
            resolved, (run_dir / root_name).resolve()
        ):
            rec.error(f"challenge {sweep_id} {artifact_kind} is outside {root_name}/")
            return False
        if valid:
            valid = _validate_examiner_markdown(
                resolved,
                artifact_kind=artifact_kind,
                pass_id=sweep_id,
                run_id=run_id,
                snapshot_id=current_snapshot_id,
                profile=profile,
                topology=run_topology,
                universe_id=_identifier(sweep, "input_universe_id"),
                inventory_id=_identifier(sweep, "input_inventory_id"),
                section_id="ARI-ALL",
                examiner_id=_identifier(sweep, "examiner_id", "examiner") or "",
                context_id=_identifier(sweep, "context_id", "context_fingerprint") or "",
                model_identity=_identifier(sweep, "model_identity", "model", "model_id") or "",
                lane="challenge",
                unit_ids=input_units,
                rec=rec,
            )
        if valid and artifact_kind == "report":
            try:
                text = resolved.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                valid = False
            expected = _id_list_json(method_evidence_ids)
            actual = _comment_marker(text, "ARI-METHOD-EVIDENCE-IDS") if valid else None
            if actual != expected:
                rec.error(
                    f"challenge {sweep_id} report marker ARI-METHOD-EVIDENCE-IDS is {actual!r}, expected {expected!r}"
                )
                valid = False
        return valid

    seen_sweep_ids: set[str] = set()
    used_method_evidence: set[str] = set()
    previous_time: _datetime.datetime | None = None
    previous_result_units: set[str] | None = None
    previous_result_edges: set[str] | None = None
    previous_result_universe_id: str | None = None
    previous_result_inventory_id: str | None = None
    total_yielded = 0
    total_integrated = 0
    final_record: dict[str, Any] = {}

    for index, raw_sweep in enumerate(sweeps):
        label = f"challenge_sweeps[{index}]"
        if not isinstance(raw_sweep, Mapping):
            rec.error(f"run.json: {label} must be an object")
            continue
        sweep = dict(raw_sweep)
        sweep_id = _identifier(sweep, "id", "sweep_id") or f"<invalid-challenge-{index}>"
        sweep_valid = True
        if not CHALLENGE_ID_RE.fullmatch(sweep_id):
            rec.error(f"run.json: {label} has invalid ARI-CH-* id")
            sweep_valid = False
        elif sweep_id in seen_sweep_ids:
            rec.error(f"run.json: duplicate challenge sweep id {sweep_id!r}")
            sweep_valid = False
        seen_sweep_ids.add(sweep_id)

        sealed_at_raw = _identifier(sweep, "sealed_at")
        sealed_at = _parse_time(sealed_at_raw) if sealed_at_raw else None
        if sealed_at is None:
            rec.error(f"run.json: {label} lacks an RFC3339 sealed_at")
            sweep_valid = False
        elif previous_time is not None and sealed_at < previous_time:
            rec.error("run.json: challenge_sweeps are not in chronological order")
            sweep_valid = False
        if sealed_at is not None:
            previous_time = sealed_at

        input_units, input_unit_values, units_ok = assigned_ids(
            sweep, "unit_ids", "unit_digest", label
        )
        input_edges, input_edge_values, edges_ok = assigned_ids(
            sweep, "edge_ids", "edge_digest", label
        )
        sweep_valid = sweep_valid and units_ok and edges_ok
        if not input_units.issubset(known_unit_ids):
            rec.error(f"run.json: {label} input units are outside the closing universe")
            sweep_valid = False
        if not input_edges.issubset(known_edge_ids):
            rec.error(f"run.json: {label} input edges are outside the closing edge ledger")
            sweep_valid = False
        input_universe_id = _identifier(sweep, "input_universe_id")
        result_universe_id = _identifier(
            sweep, "resulting_universe_id", "integrated_universe_id", "universe_id"
        )
        input_inventory_id = _identifier(sweep, "input_inventory_id")
        result_inventory_id = _identifier(sweep, "resulting_inventory_id")
        if not all(
            (input_universe_id, result_universe_id, input_inventory_id, result_inventory_id)
        ):
            rec.error(f"run.json: {label} lacks input/resulting universe or inventory IDs")
            sweep_valid = False
        if index:
            if input_units != previous_result_units or input_edges != previous_result_edges:
                rec.error(
                    f"run.json: {label} input unit/edge custody does not equal the prior derived result"
                )
                sweep_valid = False
            if input_universe_id != previous_result_universe_id:
                rec.error("run.json: challenge sweep universe revision chain is broken")
                sweep_valid = False
            if input_inventory_id != previous_result_inventory_id:
                rec.error("run.json: challenge sweep inventory revision chain is broken")
                sweep_valid = False

        for field_name in ("examiner_id", "context_id", "model_identity", "topology", "snapshot_id"):
            if not _identifier(sweep, field_name):
                rec.error(f"run.json: {label} lacks {field_name}", category="incomplete")
                sweep_valid = False
        if (_identifier(sweep, "topology") or "").lower() != run_topology:
            rec.error(f"run.json: {label} does not bind the run topology")
            sweep_valid = False
        if _identifier(sweep, "snapshot_id") != current_snapshot_id:
            rec.error(f"run.json: {label} does not bind the closing snapshot")
            sweep_valid = False

        method_refs_raw = sweep.get("method_evidence_ids")
        method_evidence_ids = list(method_refs_raw) if isinstance(method_refs_raw, list) and all(
            isinstance(item, str) and item for item in method_refs_raw
        ) else []
        if (
            not method_evidence_ids
            or len(method_evidence_ids) != len(set(method_evidence_ids))
        ):
            rec.error(
                f"run.json: {label} requires unique reciprocal method_evidence_ids",
                category="incomplete",
            )
            sweep_valid = False

        method_kinds: set[str] = set()
        custody_keys: set[str] = set()
        discovered_units: set[str] = set()
        discovered_edges: set[str] = set()
        inventory_results: list[tuple[set[str], set[str]]] = []
        methods_valid = True
        for evidence_id in method_evidence_ids:
            if evidence_id in used_method_evidence:
                rec.error(
                    f"challenge {sweep_id}: method evidence {evidence_id!r} is reused by another sweep"
                )
                methods_valid = False
            used_method_evidence.add(evidence_id)
            receipt = evidence.get(evidence_id)
            if receipt is None:
                rec.error(
                    f"challenge {sweep_id}: unknown method evidence id {evidence_id!r}",
                    category="incomplete",
                )
                methods_valid = False
                continue
            receipt_valid, method_kind, method_units, method_edges = (
                _validate_challenge_method_receipt(
                    run_dir,
                    receipt,
                    evidence_id,
                    sweep,
                    sweep_id,
                    input_units,
                    input_edges,
                    rec,
                )
            )
            methods_valid = methods_valid and receipt_valid
            if method_kind:
                method_kinds.add(method_kind)
            custody_key = _receipt_custody_key(receipt)
            if custody_key in custody_keys:
                rec.error(
                    f"challenge {sweep_id}: method receipts do not have distinct validator-derived custody"
                )
                methods_valid = False
            custody_keys.add(custody_key)
            discovered_units.update(method_units)
            discovered_edges.update(method_edges)
            if method_kind == "inventory_rescan":
                inventory_results.append(
                    (input_units | method_units, input_edges | method_edges)
                )
        if inventory_results and any(result != inventory_results[0] for result in inventory_results[1:]):
            rec.error(f"challenge {sweep_id}: inventory_rescan method receipts disagree")
            methods_valid = False
        if "inventory_rescan" not in method_kinds:
            rec.error(
                f"challenge {sweep_id}: structured inventory_rescan evidence is required to derive discovery counts",
                category="incomplete",
            )
            methods_valid = False

        result_units = input_units | discovered_units
        result_edges = input_edges | discovered_edges
        yielded_here = len(discovered_units) + len(discovered_edges)
        integrated_here = len(discovered_units & known_unit_ids) + len(
            discovered_edges & known_edge_ids
        )
        total_yielded += yielded_here
        total_integrated += integrated_here
        unknown_units = discovered_units - known_unit_ids
        unknown_edges = discovered_edges - known_edge_ids
        if unknown_units or unknown_edges:
            rec.error(
                f"challenge {sweep_id}: receipt-derived discoveries are not integrated into the closing ledgers: units={sorted(unknown_units)!r}, edges={sorted(unknown_edges)!r}",
                category="incomplete",
            )
            sweep_valid = False

        declared_methods = sweep.get("methods")
        if declared_methods is not None and declared_methods != sorted(method_kinds):
            rec.error(
                f"challenge {sweep_id}: authored methods do not exactly mirror receipt-derived method semantics"
            )
            sweep_valid = False
        compatibility_values = {
            "new_units": len(discovered_units),
            "new_edges": len(discovered_edges),
            "new_unit_ids": sorted(discovered_units),
            "new_edge_ids": sorted(discovered_edges),
            "discoveries_integrated": integrated_here,
        }
        for field_name, expected in compatibility_values.items():
            if field_name in sweep and sweep.get(field_name) != expected:
                rec.error(
                    f"challenge {sweep_id}: authored {field_name} contradicts receipt-derived value {expected!r}"
                )
                sweep_valid = False
        if yielded_here == 0:
            if result_universe_id != input_universe_id or result_inventory_id != input_inventory_id:
                rec.error(
                    f"challenge {sweep_id}: zero-yield receipt set cannot invent a universe/inventory revision"
                )
                sweep_valid = False
        else:
            if result_universe_id == input_universe_id:
                rec.error(
                    f"challenge {sweep_id}: receipt-derived discoveries require a new universe revision"
                )
                sweep_valid = False
            if discovered_units and result_inventory_id == input_inventory_id:
                rec.error(
                    f"challenge {sweep_id}: receipt-derived unit discoveries require a new inventory revision"
                )
                sweep_valid = False

        report_ok = examiner_artifact(
            sweep, sweep_id, "report", input_unit_values, method_evidence_ids
        )
        packet_ok = examiner_artifact(
            sweep, sweep_id, "packet", input_unit_values, method_evidence_ids
        )
        sweep_valid = sweep_valid and methods_valid and report_ok and packet_ok
        previous_result_units = result_units
        previous_result_edges = result_edges
        previous_result_universe_id = result_universe_id
        previous_result_inventory_id = result_inventory_id
        final_record = {
            "sweep": sweep,
            "sweep_id": sweep_id,
            "valid": sweep_valid,
            "method_kinds": method_kinds,
            "methods_valid": methods_valid,
            "report_ok": report_ok,
            "packet_ok": packet_ok,
            "input_units": input_units,
            "input_edges": input_edges,
            "result_units": result_units,
            "result_edges": result_edges,
            "new_units": len(discovered_units),
            "new_edges": len(discovered_edges),
            "sealed_at_ok": sealed_at is not None,
        }

    if not final_record:
        if full_profile:
            rec.error("final independent challenge sweep is invalid", category="incomplete")
        return {
            "discoveries_yielded": total_yielded,
            "discoveries_integrated": total_integrated,
            "new_units": 0,
            "new_edges": 0,
            "zero_yield": False,
            "sealed": False,
            "methods": [],
        }

    final = final_record["sweep"]
    final_missing: list[str] = []
    examiner = _identifier(final, "examiner_id", "examiner")
    context_id = _identifier(final, "context_id", "context_fingerprint")
    model_identity = _identifier(final, "model_identity", "model", "model_id")
    independence = final.get("independence", final.get("independent"))
    independent = independence is True or (
        isinstance(independence, str)
        and independence.lower()
        in {"independent", "independent-context", "isolated", "cross-model"}
    )
    if not final_record["sealed_at_ok"]:
        final_missing.append("RFC3339 sealed_at")
    if not examiner:
        final_missing.append("examiner")
    elif examiner in section_examiners:
        final_missing.append("examiner distinct from section lanes")
    if not independent:
        final_missing.append("independent lane")
    if not context_id or context_id in section_contexts:
        final_missing.append("distinct context_id")
    if not model_identity:
        final_missing.append("model_identity")
    if not CHALLENGE_METHOD_KINDS.issubset(final_record["method_kinds"]):
        final_missing.append("inventory_rescan plus hardened negative_space_search receipts")
    if not final_record["methods_valid"]:
        final_missing.append("current reciprocal method receipt custody")
    if final_record["new_units"] != 0 or final_record["new_edges"] != 0:
        final_missing.append("receipt-derived zero yield")
    if not final_record["report_ok"]:
        final_missing.append("current report custody")
    if not final_record["packet_ok"]:
        final_missing.append("current packet custody")
    if _identifier(final, "input_universe_id") != closing_universe_id or _identifier(
        final, "resulting_universe_id", "integrated_universe_id", "universe_id"
    ) != closing_universe_id:
        final_missing.append("closing input/resulting universe binding")
    if _identifier(final, "input_inventory_id") != closing_inventory_id or _identifier(
        final, "resulting_inventory_id"
    ) != closing_inventory_id:
        final_missing.append("closing input/resulting inventory binding")
    if final_record["input_units"] != known_unit_ids or final_record[
        "result_units"
    ] != known_unit_ids:
        final_missing.append("full closing unit custody")
    if final_record["input_edges"] != known_edge_ids or final_record[
        "result_edges"
    ] != known_edge_ids:
        final_missing.append("full closing edge custody")
    if full_profile and final_missing:
        rec.error(
            "final challenge sweep does not close saturation ("
            + ", ".join(final_missing)
            + ")",
            category="incomplete",
        )

    final_closed = not final_missing and final_record["valid"]
    return {
        "discoveries_yielded": total_yielded,
        "discoveries_integrated": total_integrated,
        "new_units": final_record["new_units"],
        "new_edges": final_record["new_edges"],
        "zero_yield": final_record["new_units"] == 0
        and final_record["new_edges"] == 0,
        "sealed": final_closed,
        "methods": sorted(final_record["method_kinds"])
        if final_record["methods_valid"]
        else [],
    }


def _closure_inputs(
    run_dir: Path,
    run: Mapping[str, Any],
    scope: Mapping[str, Any],
    sections: Mapping[str, Any],
    known_unit_ids: set[str],
    known_edge_ids: set[str],
    evidence: Mapping[str, Mapping[str, Any]],
    snapshot_id: str | None,
    effective_profile: str,
    full_profile: bool,
    rec: _Recorder,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    survey_profile = (_identifier(run, "profile") or "").lower() == "survey"
    topology_value = run.get("topology")
    topology = (
        topology_value.strip().lower()
        if isinstance(topology_value, str)
        else (_identifier(topology_value, "mode", "name") or "").lower()
        if isinstance(topology_value, dict)
        else ""
    )
    action_recorded = _policy_present(run, scope, ("action_policy", "actions", "authorization_policy"))
    confidentiality_recorded = _policy_present(
        run, scope, ("confidentiality_policy", "confidentiality", "data_handling_policy")
    )
    if full_profile and not action_recorded:
        rec.error("scope action/authorization policy is not recorded", category="incomplete")
    if full_profile and not confidentiality_recorded:
        rec.error("scope confidentiality policy is not recorded", category="incomplete")
    if full_profile and not topology:
        rec.error("run topology is not recorded", category="incomplete")
    if full_profile and topology == "solo-repeat":
        rec.error("solo-repeat topology cannot satisfy independent overlap", category="incomplete")
    if effective_profile == "assurance" and topology != "cross-model-cross-method":
        rec.error(
            "Assurance requires topology cross-model-cross-method",
            category="incomplete",
        )
    topology_coverage = {
        "mode": topology or None,
        "independent_overlap_capable": topology in {
            "parallel-same-model",
            "cross-model",
            "cross-model-cross-method",
        },
        "action_policy_recorded": action_recorded,
        "confidentiality_policy_recorded": confidentiality_recorded,
    }
    scenarios: dict[str, Any] = _scenario_counts(
        run, sections, scope, evidence, snapshot_id, rec
    ) if (full_profile or survey_profile) else {
        "planned_authorized": 0,
        "completed_authorized": 0,
        "explicit": 0,
        "observed_unit_ids": [],
    }
    action_policy = scope.get("action_policy") if isinstance(scope.get("action_policy"), dict) else {}
    dynamic_validation_authorized = any(
        action_policy.get(action_class) is True
        for action_class in DYNAMIC_VALIDATION_ACTION_CLASSES
    )
    if effective_profile in {"deep", "assurance"} and scenarios["planned_authorized"] == 0 and (
        effective_profile == "assurance" or dynamic_validation_authorized
    ):
        rec.error(
            f"{effective_profile.title()} requires at least one unique completed authorized dynamic scenario with current execution evidence",
            category="incomplete",
        )
    saturation: dict[str, Any] = _challenge_sweep(
        run_dir,
        run,
        sections,
        known_unit_ids,
        known_edge_ids,
        evidence,
        full_profile,
        rec,
    )
    if survey_profile:
        validation_plan = run.get("validation_plan")
        challenge_plan = (
            validation_plan.get("challenge_sweep")
            if isinstance(validation_plan, dict)
            else None
        )
        if not isinstance(challenge_plan, dict) or any(
            challenge_plan.get(name) is not False
            for name in ("applicable", "closure_evidence", "required")
        ):
            rec.error(
                "Survey validation_plan.challenge_sweep must record "
                "applicable=false, required=false, and closure_evidence=false",
                category="incomplete",
            )
        if (
            isinstance(validation_plan, dict)
            and validation_plan.get("final_zero_yield_challenge_sweep_required") is not False
        ):
            rec.error(
                "Survey final_zero_yield_challenge_sweep_required must be false",
                category="incomplete",
            )
        scenarios.update(
            {
                "applicable": False,
                "observed_completed_authorized": scenarios["completed_authorized"],
                "observed_planned_authorized": scenarios["planned_authorized"],
                "required": False,
            }
        )
        scenarios["completed_authorized"] = 0
        scenarios["planned_authorized"] = 0
        saturation.update(
            {
                "applicable": False,
                "closure_evidence": False,
                "observed_discoveries_integrated": saturation["discoveries_integrated"],
                "observed_discoveries_yielded": saturation["discoveries_yielded"],
                "optional_same_lane": bool(run.get("challenge_sweeps")),
                "required": False,
            }
        )
        saturation["discoveries_integrated"] = 0
        saturation["discoveries_yielded"] = 0
        saturation["methods"] = []
        saturation["zero_yield"] = False
    else:
        scenarios.update({"applicable": full_profile, "required": full_profile})
        saturation.update(
            {
                "applicable": full_profile,
                "closure_evidence": full_profile,
                "required": full_profile,
            }
        )
    return topology_coverage, scenarios, saturation


def _shape_and_binding_gates(
    run_dir: Path,
    run: Mapping[str, Any],
    scope: Mapping[str, Any],
    snapshot: Mapping[str, Any],
    inventory: Mapping[str, Any],
    sections: Mapping[str, Any],
    full_profile: bool,
    rec: _Recorder,
) -> None:
    run_id = _identifier(run, "run_id", "id")
    if not run_id:
        rec.error("run.json: run_id is required")
    profile = _identifier(run, "profile")
    if not profile:
        rec.error("run.json: profile is required")
    elif profile.lower() not in FULL_PROFILES | {"survey"}:
        rec.error(f"run.json: unsupported profile {profile!r}")
    if profile:
        for name, document in (("scope.json", scope), ("snapshot.json", snapshot)):
            linked_profile = _identifier(document, "profile")
            if (full_profile or profile.lower() == "survey") and not linked_profile:
                rec.error(f"{name}: profile binding is required for the selected profile", category="incomplete")
            elif linked_profile and linked_profile.lower() != profile.lower():
                rec.error(f"{name}: profile does not match run.json")
    topology_value = run.get("topology")
    run_topology = (
        topology_value.strip().lower()
        if isinstance(topology_value, str)
        else (_identifier(topology_value, "mode", "name") or "").lower()
        if isinstance(topology_value, dict)
        else ""
    )
    if run_topology not in TOPOLOGIES:
        rec.error(f"run.json: unsupported topology {run_topology!r}", category="incomplete")
    if run_topology == "solo-single" and (profile or "").lower() != "survey":
        rec.error("solo-single topology is valid only for the Survey profile", category="incomplete")
    scope_topology = (_identifier(scope, "topology") or "").lower()
    snapshot_topology = (_identifier(snapshot, "topology") or "").lower()
    if (full_profile or (profile or "").lower() == "survey") and not snapshot_topology:
        rec.error("snapshot.json: topology binding is required for the selected profile", category="incomplete")
    elif run_topology and snapshot_topology and snapshot_topology != run_topology:
        rec.error("snapshot.json: topology does not match run.json")
    if scope_topology and run_topology and scope_topology != run_topology:
        rec.error("scope.json: topology does not match run.json")
    for name, document in (
        ("scope.json", scope),
        ("snapshot.json", snapshot),
        ("sections.json", sections),
    ):
        linked = _identifier(document, "run_id")
        if run_id and linked != run_id:
            rec.error(f"{name}: run_id {linked!r} does not match run.json {run_id!r}")
    inventory_id = _identifier(inventory, "inventory_id", "id")
    if not inventory_id:
        rec.error("inventory.json: inventory_id is required")
    sections_inventory = _identifier(sections, "inventory_id")
    if inventory_id and sections_inventory != inventory_id:
        rec.error("sections.json: inventory_id does not match inventory.json")
    snapshot_id = _identifier(snapshot, "snapshot_id", "id")
    if not snapshot_id:
        rec.error("snapshot.json: snapshot_id is required")
    current_snapshot = _identifier(run, "current_snapshot_id")
    if current_snapshot and snapshot_id and current_snapshot != snapshot_id:
        rec.error("run.json: current_snapshot_id does not match snapshot.json", category="stale")
    if full_profile and not current_snapshot:
        rec.error("run.json: current_snapshot_id is required for closure", category="incomplete")
    if current_snapshot:
        recorded_snapshot_hash = _identifier(run, "current_snapshot_sha256")
        try:
            actual_snapshot_hash = _sha256_file(run_dir / "snapshot.json")
        except OSError:
            actual_snapshot_hash = None
        if not recorded_snapshot_hash or recorded_snapshot_hash != actual_snapshot_hash:
            rec.error("run.json: current_snapshot_sha256 does not bind snapshot.json", category="stale")
    baseline_snapshot = _identifier(run, "baseline_snapshot_id")
    if full_profile and not baseline_snapshot:
        rec.error("run.json: baseline_snapshot_id is required for closure", category="incomplete")
    elif baseline_snapshot:
        if "/" in baseline_snapshot or "\\" in baseline_snapshot or baseline_snapshot in {".", ".."}:
            rec.error("run.json: baseline_snapshot_id is unsafe")
        elif not (run_dir / "snapshots" / baseline_snapshot / "inventory.json").is_file():
            rec.error("run.json: baseline_snapshot_id has no immutable inventory custody", category="incomplete")
    for label, linked in (
        ("run.json universe_id", _identifier(run, "universe_id")),
        ("snapshot.json universe_id", _identifier(snapshot, "universe_id")),
        ("sections.json universe_id", _identifier(sections, "universe_id")),
    ):
        inventory_universe = _identifier(inventory, "universe_id")
        if inventory_universe and linked != inventory_universe:
            rec.error(f"{label} does not match inventory.json")
    snapshot_inventory = _identifier(snapshot, "inventory_id")
    if inventory_id and snapshot_inventory != inventory_id:
        rec.error("snapshot.json: inventory_id does not match inventory.json")
    scope_inventory = inventory.get("scope")
    if not isinstance(scope_inventory, dict):
        rec.error("inventory.json: scope must be an object")
    else:
        for field_name, default in (("include_paths", ["."]), ("exclude_globs", [])):
            scope_value = scope.get(field_name, default)
            inventory_value = scope_inventory.get(field_name, default)
            if scope_value != inventory_value:
                rec.error(f"inventory.json: scope {field_name} does not match scope.json")
        if scope.get("follow_symlinks", False) != scope_inventory.get("follow_symlinks", False):
            rec.error("inventory.json: follow_symlinks policy does not match scope.json")
        if scope.get("omission_policies", []) != scope_inventory.get("omission_policies", []):
            rec.error("inventory.json: omission_policies do not match frozen scope.json")
    if scope.get("content_policy") != inventory.get("content_policy"):
        rec.error("inventory.json: content_policy does not match scope.json")

    roots: list[tuple[str, Path]] = []
    for name, document in (
        ("run.json", run),
        ("scope.json", scope),
        ("snapshot.json", snapshot),
        ("inventory.json", inventory),
    ):
        raw_root = _identifier(document, "root", "project_root")
        if raw_root:
            candidate = Path(raw_root).expanduser()
            roots.append((name, (run_dir / candidate).resolve() if not candidate.is_absolute() else candidate.resolve()))
    project = run.get("project")
    if isinstance(project, dict) and (project_root := _identifier(project, "root")):
        candidate = Path(project_root).expanduser()
        roots.append(("run.json project.root", (run_dir / candidate).resolve() if not candidate.is_absolute() else candidate.resolve()))
    if roots and len({path for _, path in roots}) != 1:
        rec.error("project root bindings disagree: " + ", ".join(f"{name}={path}" for name, path in roots))
    try:
        scope_digest = _sha256_file(run_dir / "scope.json")
    except OSError:
        scope_digest = None
    for name, document in (("run.json", run), ("snapshot.json", snapshot)):
        recorded = _identifier(document, "scope_sha256")
        if recorded:
            if scope_digest and recorded != scope_digest:
                rec.error(f"{name}: scope_sha256 does not match scope.json")
        elif full_profile:
            rec.error(f"{name}: scope_sha256 is required for closure", category="incomplete")


def _inventory_identity_pair(document: Mapping[str, Any]) -> tuple[str, str]:
    """Reconstruct the identities emitted by ``ari_inventory``.

    Imported external inventories are not trusted merely because a scope
    record repeats their IDs.  Both identifiers are derived from the imported
    document's canonical semantic content, with the same empty-universe seed
    used when an inventory is first created.
    """

    identity_source = dict(document)
    identity_source["universe_id"] = ""
    identity_basis = {
        key: value
        for key, value in identity_source.items()
        if key not in {"captured_at", "inventory_id", "generated_by"}
    }
    digest = _sha256_bytes(
        json.dumps(
            identity_basis,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
    )[:24]
    return f"ARI-INV-{digest}", f"ARI-U-{digest}"


def _external_attestation_is_current(
    receipt: Mapping[str, Any], evidence_id: str, rec: _Recorder
) -> bool:
    captured_raw = _identifier(receipt, "captured_at")
    captured = _parse_time(captured_raw) if captured_raw else None
    expires_raw = _identifier(receipt, "expires_at")
    expires = _parse_time(expires_raw) if expires_raw else None
    ttl = receipt.get("ttl_seconds")
    now = _datetime.datetime.now(_datetime.timezone.utc)
    if captured is None:
        rec.error(
            f"external-root attestation {evidence_id}: current custody requires valid captured_at"
        )
        return False
    if captured > now:
        rec.error(
            f"external-root attestation {evidence_id}: captured_at is in the future"
        )
        return False
    if ttl is not None:
        if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl < 0:
            rec.error(
                f"external-root attestation {evidence_id}: ttl_seconds must be a non-negative integer"
            )
            return False
        expires = captured + _datetime.timedelta(seconds=ttl)
    elif expires is None:
        rec.error(
            f"external-root attestation {evidence_id}: current custody requires ttl_seconds or expires_at"
        )
        return False
    if expires <= captured:
        rec.error(
            f"external-root attestation {evidence_id}: expiry must be later than captured_at"
        )
        return False
    if expires <= now:
        rec.error(
            f"external-root attestation {evidence_id}: attestation custody has expired",
            category="stale",
        )
        return False
    return True


def _external_image_capture_freshness(
    imported: Mapping[str, Any],
    root_id: str,
    scope: Mapping[str, Any],
    rec: _Recorder,
) -> tuple[str, _datetime.datetime, int] | None:
    """Return the frozen freshness binding for an imported external image.

    ``inventory_id`` deliberately excludes acquisition time, so an imported
    inventory is only semantic inventory *as of* its capture.  Freshness is
    therefore derived independently from the exact imported ``captured_at``
    and the frozen external-receipt TTL.  A reciprocal capture attestation
    later binds that timestamp and the exact outer inventory bytes, preventing
    a timestamp-only edit from renewing custody.
    """

    captured_raw = _identifier(imported, "captured_at")
    if not captured_raw:
        rec.error(
            f"external root {root_id!r}: imported inventory requires captured_at"
        )
        return None
    captured = _parse_time(captured_raw)
    if captured is None:
        rec.error(
            f"external root {root_id!r}: imported inventory captured_at must be RFC3339 with a timezone"
        )
        return None

    analysis_policy = scope.get("analysis_policy")
    ttl_policy = (
        analysis_policy.get("ttl")
        if isinstance(analysis_policy, Mapping)
        else None
    )
    maximum = (
        ttl_policy.get("external_receipt_seconds")
        if isinstance(ttl_policy, Mapping)
        else None
    )
    if not isinstance(maximum, int) or isinstance(maximum, bool) or maximum < 0:
        rec.error(
            f"external root {root_id!r}: frozen scope analysis_policy.ttl.external_receipt_seconds must be a non-negative integer",
            category="incomplete",
        )
        return None

    now = _datetime.datetime.now(_datetime.timezone.utc)
    if captured > now:
        rec.error(
            f"external root {root_id!r}: imported inventory captured_at is in the future",
            category="stale",
        )
        return None
    if captured + _datetime.timedelta(seconds=maximum) <= now:
        rec.error(
            f"external root {root_id!r}: imported inventory image capture has expired under the frozen external_receipt_seconds TTL",
            category="stale",
        )
        return None
    return captured_raw, captured, maximum


def _root_model_gate(
    run_dir: Path,
    scope: Mapping[str, Any],
    canonical_root: Path | None,
    claims: Sequence[Mapping[str, Any]],
    evidence: Mapping[str, Mapping[str, Any]],
    rec: _Recorder,
) -> dict[str, Any]:
    """Validate the one-root model and every represented external root.

    An external root is never merged into the canonical inventory.  It either
    remains explicitly opaque behind current attestation and qualified claim
    dependencies, or it is represented by a separately imported, hash-bound
    ``ari.inventory.v1`` whose internal identities are independently checked.
    """

    coverage = {
        "canonical_roots": 0,
        "external_roots": 0,
        "opaque_attested": 0,
        "imaged": 0,
        "validated_external_roots": 0,
    }
    root_model = scope.get("root_model")
    if not isinstance(root_model, dict):
        rec.error("scope.json: root_model must be an object")
        return coverage

    count = root_model.get("canonical_root_count")
    if not isinstance(count, int) or isinstance(count, bool) or count != 1:
        rec.error("scope.json: root_model.canonical_root_count must be the exact integer 1")
    else:
        coverage["canonical_roots"] = 1

    canonical_raw = _identifier(root_model, "canonical_filesystem_root")
    if not canonical_raw:
        rec.error("scope.json: root_model.canonical_filesystem_root is required")
    else:
        candidate = Path(canonical_raw).expanduser()
        if not candidate.is_absolute():
            rec.error("scope.json: root_model.canonical_filesystem_root must be absolute")
        elif canonical_root is None or candidate.resolve(strict=False) != canonical_root.resolve(strict=False):
            rec.error(
                "scope.json: root_model.canonical_filesystem_root does not match the snapshot-bound root"
            )

    external_raw = root_model.get("external_roots")
    if not isinstance(external_raw, list):
        rec.error("scope.json: root_model.external_roots must be an array")
        return coverage
    coverage["external_roots"] = len(external_raw)

    records: list[tuple[str, Mapping[str, Any]]] = []
    seen_ids: set[str] = set()
    seen_locators: dict[str, str] = {}
    for index, raw_record in enumerate(external_raw):
        if not isinstance(raw_record, dict):
            rec.error(f"scope.json: external root {index} must be an object")
            continue
        root_id = _identifier(raw_record, "id")
        if not root_id or not EXTERNAL_ROOT_ID_RE.fullmatch(root_id):
            rec.error(f"scope.json: external root {index} has an invalid safe id")
            continue
        if root_id in seen_ids:
            rec.error(f"scope.json: duplicate represented external root id {root_id!r}")
            continue
        seen_ids.add(root_id)
        locator = _identifier(raw_record, "locator")
        if not locator:
            rec.error(f"scope.json: external root {root_id!r} requires locator")
        elif locator in seen_locators:
            rec.error(
                f"scope.json: external roots {seen_locators[locator]!r} and {root_id!r} "
                "represent the same locator under different ids"
            )
        else:
            seen_locators[locator] = root_id
        records.append((root_id, raw_record))

    claim_dependencies: dict[str, list[Mapping[str, Any]]] = {root_id: [] for root_id in seen_ids}
    for claim in claims:
        if "external_root_ids" not in claim:
            continue
        claim_id = _identifier(claim, "id", "claim_id") or "<unknown>"
        raw_ids = claim.get("external_root_ids")
        if not isinstance(raw_ids, list) or not raw_ids or not all(
            isinstance(value, str) and value for value in raw_ids
        ):
            rec.error(f"claim {claim_id}: external_root_ids must be a non-empty string array")
            continue
        if len(raw_ids) != len(set(raw_ids)):
            rec.error(f"claim {claim_id}: external_root_ids contains duplicates")
        for unknown in sorted(set(raw_ids) - seen_ids):
            rec.error(f"claim {claim_id}: names unknown external root {unknown!r}")
        for root_id in set(raw_ids) & seen_ids:
            claim_dependencies[root_id].append(claim)

    for evidence_id, receipt in evidence.items():
        if "represented_external_root" not in receipt:
            continue
        represented = receipt.get("represented_external_root")
        if not isinstance(represented, dict):
            rec.error(
                f"evidence {evidence_id}: represented_external_root must be an id/locator object"
            )
            continue
        represented_id = _identifier(represented, "id")
        represented_locator = _identifier(represented, "locator")
        if not represented_id or not represented_locator:
            rec.error(
                f"evidence {evidence_id}: represented_external_root requires exact id and locator"
            )
        elif represented_id not in seen_ids:
            rec.error(
                f"evidence {evidence_id}: names unknown represented external root {represented_id!r}"
            )

    for root_id, record in records:
        representation = (
            (_identifier(record, "representation") or "")
            .upper()
            .replace("-", "_")
            .replace(" ", "_")
        )
        locator = _identifier(record, "locator")
        root_valid = bool(locator)
        if representation == "OPAQUE_ATTESTED":
            coverage["opaque_attested"] += 1
            matching_attestations: dict[str, Mapping[str, Any]] = {}
            for evidence_id, receipt in evidence.items():
                represented = receipt.get("represented_external_root")
                if not isinstance(represented, dict) or _identifier(represented, "id") != root_id:
                    continue
                if _identifier(represented, "locator") != locator:
                    rec.error(
                        f"external root {root_id!r}: attestation {evidence_id} locator does not match frozen scope"
                    )
                    root_valid = False
                    continue
                if _evidence_kind(receipt) not in ATTESTATION_EVIDENCE_KINDS:
                    rec.error(
                        f"external root {root_id!r}: evidence {evidence_id} is not an attestation"
                    )
                    root_valid = False
                    continue
                if receipt.get("__valid__") is not True:
                    rec.error(
                        f"external root {root_id!r}: attestation {evidence_id} is not current admissible evidence"
                    )
                    root_valid = False
                    continue
                if (_identifier(receipt, "applicability") or "UNCERTAIN").upper() == "UNCERTAIN":
                    rec.error(
                        f"external root {root_id!r}: attestation {evidence_id} has UNCERTAIN applicability"
                    )
                    root_valid = False
                    continue
                if not _external_attestation_is_current(receipt, evidence_id, rec):
                    root_valid = False
                    continue
                matching_attestations[evidence_id] = receipt
            if not matching_attestations:
                rec.error(
                    f"external root {root_id!r}: OPAQUE_ATTESTED requires a current, locator-bound attestation receipt"
                )
                root_valid = False

            dependencies = claim_dependencies.get(root_id, [])
            if not dependencies:
                rec.error(
                    f"external root {root_id!r}: OPAQUE_ATTESTED requires at least one dependent material claim"
                )
                root_valid = False
            for claim in dependencies:
                claim_id = _identifier(claim, "id", "claim_id") or "<unknown>"
                evidence_ids = claim.get("evidence_ids")
                linked_ids = (
                    set(evidence_ids) & set(matching_attestations)
                    if isinstance(evidence_ids, list)
                    and all(isinstance(value, str) for value in evidence_ids)
                    else set()
                )
                reciprocally_linked = {
                    evidence_id
                    for evidence_id in linked_ids
                    if claim_id in matching_attestations[evidence_id].get("claim_ids", [])
                }
                limitations = claim.get("limitations")
                state = (_identifier(claim, "state", "status") or "").lower()
                if claim.get("material") is not True:
                    rec.error(
                        f"external root {root_id!r}: dependent claim {claim_id} must be explicitly material"
                    )
                    root_valid = False
                if not reciprocally_linked:
                    rec.error(
                        f"external root {root_id!r}: dependent claim {claim_id} does not reciprocally cite a current root attestation"
                    )
                    root_valid = False
                if not isinstance(limitations, list) or not any(
                    isinstance(value, str) and value.strip() for value in limitations
                ):
                    rec.error(
                        f"external root {root_id!r}: dependent claim {claim_id} must preserve an explicit attestation limitation"
                    )
                    root_valid = False
                if state == "stale" or not state:
                    rec.error(
                        f"external root {root_id!r}: dependent claim {claim_id} is not a current qualified claim"
                    )
                    root_valid = False
            if root_valid:
                coverage["validated_external_roots"] += 1
                rec.qualify(
                    f"external root {root_id!r} remains opaque and attestation-dependent"
                )
            continue

        if representation not in {"IMAGED", "SEPARATELY_IMAGED"}:
            rec.error(
                f"external root {root_id!r}: representation must be OPAQUE_ATTESTED or SEPARATELY_IMAGED"
            )
            continue
        coverage["imaged"] += 1
        custody = record.get("custody")
        expected_path = f"external-roots/{root_id}/inventory.json"
        if not isinstance(custody, dict):
            rec.error(f"external root {root_id!r}: imported inventory custody is required")
            continue
        if _identifier(custody, "path") != expected_path:
            rec.error(
                f"external root {root_id!r}: custody path must be exactly {expected_path!r}"
            )
            root_valid = False
        artifact_ok = _validate_run_artifact(
            run_dir, custody, f"external root {root_id!r} inventory custody", rec
        )
        root_valid = root_valid and artifact_ok
        path = _safe_relative(
            run_dir, expected_path, f"external root {root_id!r} inventory custody", rec
        )
        imported: dict[str, Any] | None = None
        if path is not None and path.is_file():
            try:
                parsed = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError) as exc:
                rec.error(f"external root {root_id!r}: cannot parse imported inventory: {exc}")
                root_valid = False
            else:
                if not isinstance(parsed, dict):
                    rec.error(f"external root {root_id!r}: imported inventory must be an object")
                    root_valid = False
                else:
                    imported = parsed
        if imported is None:
            continue
        if imported.get("schema") != SCHEMAS["inventory.json"]:
            rec.error(
                f"external root {root_id!r}: imported inventory schema must be {SCHEMAS['inventory.json']!r}"
            )
            root_valid = False
        imported_inventory_id = _identifier(imported, "inventory_id")
        imported_universe_id = _identifier(imported, "universe_id")
        recorded_inventory_id = _identifier(record, "inventory_id")
        recorded_universe_id = _identifier(record, "universe_id")
        if not recorded_inventory_id or recorded_inventory_id != imported_inventory_id:
            rec.error(
                f"external root {root_id!r}: recorded inventory_id does not match imported custody"
            )
            root_valid = False
        if not recorded_universe_id or recorded_universe_id != imported_universe_id:
            rec.error(
                f"external root {root_id!r}: recorded universe_id does not match imported custody"
            )
            root_valid = False
        imported_root = _identifier(imported, "root")
        if not imported_root or not Path(imported_root).expanduser().is_absolute():
            rec.error(f"external root {root_id!r}: imported inventory root must be absolute")
            root_valid = False
        elif locator != imported_root:
            rec.error(
                f"external root {root_id!r}: locator does not match imported inventory root"
            )
            root_valid = False
        elif canonical_root is not None and Path(imported_root).expanduser().resolve(strict=False) == canonical_root.resolve(strict=False):
            rec.error(
                f"external root {root_id!r}: imported root aliases the canonical filesystem root"
            )
            root_valid = False
        expected_inventory_id, expected_universe_id = _inventory_identity_pair(imported)
        if imported_inventory_id != expected_inventory_id:
            rec.error(
                f"external root {root_id!r}: imported inventory_id is not derived from its semantic content"
            )
            root_valid = False
        if imported_universe_id != expected_universe_id:
            rec.error(
                f"external root {root_id!r}: imported universe_id is not derived from its semantic content"
            )
            root_valid = False

        freshness = _external_image_capture_freshness(imported, root_id, scope, rec)
        if freshness is None:
            root_valid = False
            imported_captured_raw = None
        else:
            imported_captured_raw, _, _ = freshness

        matching_capture_receipts: dict[str, Mapping[str, Any]] = {}
        for evidence_id, receipt in evidence.items():
            represented = receipt.get("represented_external_root")
            if not isinstance(represented, Mapping) or _identifier(
                represented, "id"
            ) != root_id:
                continue
            capture = receipt.get("captured_external_inventory")
            if not isinstance(capture, Mapping):
                continue
            capture_valid = True
            if _identifier(represented, "locator") != locator:
                rec.error(
                    f"external root {root_id!r}: capture receipt {evidence_id} locator does not match frozen scope"
                )
                capture_valid = False
            if _evidence_kind(receipt) not in ATTESTATION_EVIDENCE_KINDS:
                rec.error(
                    f"external root {root_id!r}: capture receipt {evidence_id} must be an attestation"
                )
                capture_valid = False
            if receipt.get("__valid__") is not True:
                rec.error(
                    f"external root {root_id!r}: capture receipt {evidence_id} is not current admissible evidence"
                )
                capture_valid = False
            if (_identifier(receipt, "applicability") or "UNCERTAIN").upper() == "UNCERTAIN":
                rec.error(
                    f"external root {root_id!r}: capture receipt {evidence_id} has UNCERTAIN applicability"
                )
                capture_valid = False
            if imported_captured_raw is not None and _identifier(
                receipt, "captured_at"
            ) != imported_captured_raw:
                rec.error(
                    f"external root {root_id!r}: capture receipt {evidence_id} captured_at does not exactly bind the imported inventory capture"
                )
                capture_valid = False

            expected_capture = {
                "path": expected_path,
                "sha256": _identifier(custody, "sha256", "hash"),
                "inventory_id": imported_inventory_id,
                "universe_id": imported_universe_id,
                "root": imported_root,
                "captured_at": imported_captured_raw,
            }
            for field_name, expected_value in expected_capture.items():
                if expected_value is None or _identifier(capture, field_name) != expected_value:
                    rec.error(
                        f"external root {root_id!r}: capture receipt {evidence_id} does not exactly bind imported inventory {field_name}"
                    )
                    capture_valid = False
            if capture_valid:
                matching_capture_receipts[evidence_id] = receipt

        if not matching_capture_receipts:
            rec.error(
                f"external root {root_id!r}: SEPARATELY_IMAGED requires a current reciprocal capture attestation binding exact inventory bytes, identity, root, and capture time"
            )
            root_valid = False

        dependencies = claim_dependencies.get(root_id, [])
        if not dependencies:
            rec.error(
                f"external root {root_id!r}: SEPARATELY_IMAGED requires at least one dependent material inventory-as-of claim"
            )
            root_valid = False
        for claim in dependencies:
            claim_id = _identifier(claim, "id", "claim_id") or "<unknown>"
            evidence_ids = claim.get("evidence_ids")
            linked_ids = (
                set(evidence_ids) & set(matching_capture_receipts)
                if isinstance(evidence_ids, list)
                and all(isinstance(value, str) for value in evidence_ids)
                else set()
            )
            reciprocally_linked = {
                evidence_id
                for evidence_id in linked_ids
                if claim_id
                in _reference_values(
                    matching_capture_receipts[evidence_id], (), ("claim_ids",)
                )
            }
            surface_ids = claim.get("surface_ids")
            limitations = claim.get("limitations")
            receipt_limitations = {
                limitation
                for evidence_id in reciprocally_linked
                for limitation in matching_capture_receipts[evidence_id].get(
                    "limitations", []
                )
                if isinstance(limitation, str) and limitation.strip()
            }
            shared_as_of_limitations = {
                limitation
                for limitation in (limitations if isinstance(limitations, list) else [])
                if isinstance(limitation, str)
                and limitation in receipt_limitations
                and imported_captured_raw is not None
                and imported_captured_raw in limitation
                and "as of" in limitation.lower()
            }
            as_of_map = claim.get("external_root_as_of")
            state = (_identifier(claim, "state", "status") or "").lower()
            assertion_class = (
                _identifier(claim, "assertion_class", "claim_class") or ""
            ).upper()
            subject_class = (_identifier(claim, "subject_class") or "").upper()
            if claim.get("material") is not True:
                rec.error(
                    f"external root {root_id!r}: dependent claim {claim_id} must be explicitly material"
                )
                root_valid = False
            if claim.get("__gate_valid__") is not True or state in {
                "unknown",
                "disputed",
                "stale",
            }:
                rec.error(
                    f"external root {root_id!r}: dependent claim {claim_id} is not a current admissible claim"
                )
                root_valid = False
            if assertion_class != "EXTERNAL_STATE" or subject_class != "EXTERNAL_ACTOR":
                rec.error(
                    f"external root {root_id!r}: dependent claim {claim_id} must classify the image as EXTERNAL_STATE of an EXTERNAL_ACTOR, never runtime behavior"
                )
                root_valid = False
            if not isinstance(surface_ids, list) or not surface_ids or not all(
                isinstance(value, str) and value in CANON_SURFACE_IDS
                for value in surface_ids
            ) or len(surface_ids) != len(set(surface_ids)):
                rec.error(
                    f"external root {root_id!r}: dependent claim {claim_id} requires exact unique canon surface_ids"
                )
                root_valid = False
            if not reciprocally_linked:
                rec.error(
                    f"external root {root_id!r}: dependent claim {claim_id} does not reciprocally cite a current exact capture receipt"
                )
                root_valid = False
            if not isinstance(as_of_map, Mapping) or as_of_map.get(root_id) != imported_captured_raw:
                rec.error(
                    f"external root {root_id!r}: dependent claim {claim_id} external_root_as_of must exactly bind the imported captured_at"
                )
                root_valid = False
            if not shared_as_of_limitations:
                rec.error(
                    f"external root {root_id!r}: dependent claim {claim_id} must preserve a reciprocal explicit 'as of {imported_captured_raw}' inventory limitation"
                )
                root_valid = False
        if root_valid:
            coverage["validated_external_roots"] += 1
            rec.qualify(
                f"external root {root_id!r} is an inventory image as of {imported_captured_raw}, not live/current behavior"
            )
    return coverage


def _bound_json_artifact(
    run_dir: Path,
    reference: Any,
    label: str,
    expected_schema: str,
    rec: _Recorder,
) -> tuple[dict[str, Any] | None, Path | None]:
    if not isinstance(reference, dict):
        rec.error(f"{label}: hash-bound JSON artifact reference is required", category="incomplete")
        return None, None
    if not _validate_run_artifact(run_dir, reference, label, rec):
        return None, None
    path_raw, _ = _artifact_reference(reference)
    path = _safe_relative(run_dir, path_raw, label, rec) if path_raw else None
    if path is None:
        return None, None
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        rec.error(f"{label}: cannot parse bound JSON: {exc}")
        return None, path
    if not isinstance(document, dict):
        rec.error(f"{label}: bound JSON top level must be an object")
        return None, path
    if document.get("schema") != expected_schema:
        rec.error(
            f"{label}: schema must be {expected_schema!r}, got {document.get('schema')!r}",
            category="incomplete",
        )
        return None, path
    return document, path


def _incremental_claim_semantics(record: Mapping[str, Any]) -> dict[str, Any]:
    """Return snapshot-independent, load-bearing claim semantics."""

    return {
        "statement": _identifier(record, "statement", "claim", "text"),
        "assertion_class": _identifier(record, "assertion_class"),
        "subject_class": _identifier(record, "subject_class"),
        "section_id": _identifier(record, "section_id"),
        "material": record.get("material"),
        "state": (_identifier(record, "state", "status") or "").upper(),
        "basis": sorted(record.get("basis", [])) if isinstance(record.get("basis"), list) else record.get("basis"),
        "applicability": (_identifier(record, "applicability") or "").upper(),
        "conditions": record.get("conditions"),
        "limitations": record.get("limitations"),
        "depends_on_claims": sorted(
            _reference_values(
                record,
                (),
                ("depends_on_claims", "depends_on_claim_ids"),
            )
        ),
        "disagreement_id": _identifier(record, "disagreement_id", "dispute_id"),
        "endpoint_ids": sorted(_reference_values(record, (), ("endpoint_ids",))),
        "item_ids": sorted(
            _reference_values(record, ("item_id", "unit_id"), ("item_ids", "unit_ids"))
        ),
        "surface_ids": sorted(_reference_values(record, (), ("surface_ids",))),
        "external_root_ids": sorted(_reference_values(record, (), ("external_root_ids",))),
        "supersedes_claim_ids": sorted(
            _reference_values(
                record,
                ("supersedes_claim_id",),
                ("supersedes_claim_ids",),
            )
        ),
        "superseded_by_claim_id": _identifier(
            record, "superseded_by_claim_id", "superseded_by"
        ),
        "revival_of_claim_id": _identifier(record, "revival_of_claim_id"),
        "terminal": record.get("terminal"),
    }


def _incremental_reverse_claim_graph(
    claims: Mapping[str, Mapping[str, Any]],
    label: str,
    rec: _Recorder,
) -> tuple[dict[str, set[str]], bool]:
    """Build dependency->dependent edges and reject malformed/cyclic graphs."""

    reverse: dict[str, set[str]] = {claim_id: set() for claim_id in claims}
    dependencies: dict[str, set[str]] = {claim_id: set() for claim_id in claims}
    valid = True
    for claim_id, claim in claims.items():
        primary = claim.get("depends_on_claims")
        alias = claim.get("depends_on_claim_ids")
        if primary is not None and alias is not None and primary != alias:
            rec.error(
                f"{label} claim {claim_id} has contradictory dependency arrays",
                category="incomplete",
            )
            valid = False
        raw = primary if primary is not None else alias if alias is not None else []
        if not isinstance(raw, list) or not all(isinstance(value, str) and value for value in raw):
            rec.error(
                f"{label} claim {claim_id} depends_on_claims must be a string array",
                category="incomplete",
            )
            valid = False
            continue
        if len(raw) != len(set(raw)):
            rec.error(
                f"{label} claim {claim_id} has duplicate claim dependencies",
                category="incomplete",
            )
            valid = False
        for dependency_id in set(raw):
            if dependency_id == claim_id:
                rec.error(
                    f"{label} claim dependency graph contains self-cycle {claim_id!r}",
                    category="incomplete",
                )
                valid = False
                continue
            if dependency_id not in claims:
                rec.error(
                    f"{label} claim {claim_id} depends on unknown claim {dependency_id!r}",
                    category="incomplete",
                )
                valid = False
                continue
            dependencies[claim_id].add(dependency_id)
            reverse[dependency_id].add(claim_id)

    # Use an explicit DFS stack. Real canons can have thousands of atomic
    # claims, so recursive traversal would turn a long but valid dependency
    # chain into an unhandled Python RecursionError instead of a validation
    # result.
    dependency_order = {
        claim_id: sorted(claim_dependencies)
        for claim_id, claim_dependencies in dependencies.items()
    }
    state: dict[str, int] = {claim_id: 0 for claim_id in claims}
    reported_cycles: set[tuple[str, ...]] = set()

    for root_claim_id in sorted(claims):
        if state[root_claim_id] != 0:
            continue
        path: list[str] = [root_claim_id]
        path_positions = {root_claim_id: 0}
        stack: list[tuple[str, int]] = [(root_claim_id, 0)]
        state[root_claim_id] = 1
        while stack:
            claim_id, next_index = stack[-1]
            neighbors = dependency_order[claim_id]
            if next_index >= len(neighbors):
                stack.pop()
                state[claim_id] = 2
                path_positions.pop(claim_id, None)
                path.pop()
                continue
            dependency_id = neighbors[next_index]
            stack[-1] = (claim_id, next_index + 1)
            if state[dependency_id] == 0:
                state[dependency_id] = 1
                path_positions[dependency_id] = len(path)
                path.append(dependency_id)
                stack.append((dependency_id, 0))
            elif state[dependency_id] == 1:
                cycle_start = path_positions[dependency_id]
                cycle = tuple(path[cycle_start:] + [dependency_id])
                if cycle not in reported_cycles:
                    rec.error(
                        f"{label} claim dependency graph contains cycle {' -> '.join(cycle)}",
                        category="incomplete",
                    )
                    reported_cycles.add(cycle)
                valid = False
    return reverse, valid


def _incremental_section_index(
    document: Mapping[str, Any],
    label: str,
    rec: _Recorder,
) -> tuple[dict[str, Mapping[str, Any]], dict[str, set[str]]]:
    records: dict[str, Mapping[str, Any]] = {}
    owners: dict[str, set[str]] = {}
    raw_sections = document.get("sections", [])
    if not isinstance(raw_sections, list):
        rec.error(f"incremental {label} sections ledger has no sections array", category="incomplete")
        raw_sections = []
    for index, section in enumerate(raw_sections):
        if not isinstance(section, dict):
            rec.error(f"incremental {label} section {index} is not an object", category="incomplete")
            continue
        section_id = _identifier(section, "id", "section_id")
        if not section_id or section_id in records:
            rec.error(
                f"incremental {label} sections ledger has invalid/duplicate id {section_id!r}",
                category="incomplete",
            )
            continue
        records[section_id] = section
        for item_id in _reference_values(section, (), ("item_ids", "inventory_items", "owns")):
            owners.setdefault(item_id, set()).add(section_id)
    ownership = document.get("ownership")
    if not isinstance(ownership, dict):
        rec.error(f"incremental {label} sections ledger has no ownership object", category="incomplete")
    else:
        for item_id, raw_owner in ownership.items():
            owner = raw_owner if isinstance(raw_owner, str) else _identifier(raw_owner, "section_id", "owner") if isinstance(raw_owner, dict) else None
            if isinstance(item_id, str) and owner:
                owners.setdefault(item_id, set()).add(owner)
    return records, owners


def _incremental_edge_claim_ids(edge: Mapping[str, Any]) -> set[str]:
    result = set(
        _reference_values(
            edge,
            ("claim_id", "producer_claim_id", "consumer_claim_id"),
            (
                "claim_ids",
                "producer_claim_ids",
                "consumer_claim_ids",
                "source_claim_ids",
                "destination_claim_ids",
            ),
        )
    )
    for side in ("producer", "consumer", "producer_reconciliation", "consumer_reconciliation"):
        value = edge.get(side)
        if isinstance(value, dict):
            result.update(_reference_values(value, ("claim_id",), ("claim_ids",)))
    return result


def _incremental_dispute_claim_ids(
    claims: Mapping[str, Mapping[str, Any]],
    disagreements: Sequence[Mapping[str, Any]],
) -> set[str]:
    result = {
        claim_id
        for claim_id, claim in claims.items()
        if (_identifier(claim, "state", "status") or "").lower()
        in {"disputed", "unknown", "unresolved"}
    }
    for disagreement in disagreements:
        state = (_identifier(disagreement, "state", "status") or "open").lower()
        if state not in OPEN_DISAGREEMENT_STATUSES | {"blocked", "accepted_qualification"}:
            continue
        result.update(
            _reference_values(
                disagreement,
                ("claim_id",),
                ("claim_ids", "competing_claim_ids", "affected_claim_ids"),
            )
        )
    return result & set(claims)


def _incremental_receipt_expired(receipt: Mapping[str, Any]) -> bool:
    captured_raw = _identifier(receipt, "captured_at")
    captured = _parse_time(captured_raw) if captured_raw else None
    expires_raw = _identifier(receipt, "__effective_expires_at__", "expires_at")
    expires = _parse_time(expires_raw) if expires_raw else None
    ttl = receipt.get("ttl_seconds")
    if isinstance(ttl, int) and not isinstance(ttl, bool) and ttl >= 0 and captured is not None:
        expires = captured + _datetime.timedelta(seconds=ttl)
    return expires is not None and expires <= _datetime.datetime.now(_datetime.timezone.utc)


def _derive_incremental_invalidation(
    prior_claims: Mapping[str, Mapping[str, Any]],
    current_claims: Mapping[str, Mapping[str, Any]],
    prior_sections: Mapping[str, Any],
    current_sections: Mapping[str, Any],
    prior_edges: Sequence[Mapping[str, Any]],
    current_edges: Sequence[Mapping[str, Any]],
    prior_disagreements: Sequence[Mapping[str, Any]],
    current_disagreements: Sequence[Mapping[str, Any]],
    prior_inventory: Mapping[str, Any] | None,
    current_inventory: Mapping[str, Any],
    inventory_diff: Mapping[str, Any] | None,
    current_evidence: Mapping[str, Mapping[str, Any]],
    rec: _Recorder,
) -> dict[str, Any]:
    """Derive exact impact sets without trusting delta attestations."""

    prior_reverse, prior_graph_valid = _incremental_reverse_claim_graph(
        prior_claims, "incremental prior", rec
    )
    current_reverse, current_graph_valid = _incremental_reverse_claim_graph(
        current_claims, "incremental current", rec
    )
    prior_section_records, prior_owners = _incremental_section_index(
        prior_sections, "prior", rec
    )
    current_section_records, current_owners = _incremental_section_index(
        current_sections, "current", rec
    )
    all_claims = set(prior_claims) | set(current_claims)
    semantic_changed = {
        claim_id
        for claim_id in set(prior_claims) & set(current_claims)
        if _incremental_claim_semantics(prior_claims[claim_id])
        != _incremental_claim_semantics(current_claims[claim_id])
    }
    removed = set(prior_claims) - set(current_claims)
    current_disputed = _incremental_dispute_claim_ids(
        current_claims, current_disagreements
    )
    disputed = _incremental_dispute_claim_ids(
        prior_claims, prior_disagreements
    ) | current_disputed
    seeds = set(semantic_changed) | removed | disputed
    inventory_seed_ids: set[str] = set()
    direct_sections: set[str] = set()
    unmapped_paths: set[str] = set()

    def inventory_indexes(document: Mapping[str, Any] | None) -> tuple[dict[str, Mapping[str, Any]], dict[str, Mapping[str, Any]]]:
        by_path: dict[str, Mapping[str, Any]] = {}
        by_id: dict[str, Mapping[str, Any]] = {}
        raw_items = document.get("items", []) if isinstance(document, Mapping) else []
        if isinstance(raw_items, list):
            for item in raw_items:
                if not isinstance(item, dict):
                    continue
                path = _identifier(item, "path")
                item_id = _identifier(item, "id", "item_id")
                if path:
                    by_path[path] = item
                if item_id:
                    by_id[item_id] = item
        return by_path, by_id

    prior_by_path, _ = inventory_indexes(prior_inventory)
    current_by_path, _ = inventory_indexes(current_inventory)
    claims_by_section: dict[str, set[str]] = {}
    claim_units: dict[str, set[str]] = {}
    for claim_id, claim in {**prior_claims, **current_claims}.items():
        section_id = _identifier(claim, "section_id")
        if section_id:
            claims_by_section.setdefault(section_id, set()).add(claim_id)
        claim_units[claim_id] = set(
            _reference_values(claim, ("item_id", "unit_id"), ("item_ids", "unit_ids"))
        )

    receipt_claims: dict[str, set[str]] = {}
    receipt_paths: dict[str, str] = {}
    for evidence_id, receipt in current_evidence.items():
        receipt_claims[evidence_id] = set(
            _reference_values(receipt, ("claim_id",), ("claim_ids",))
        ) | {
            claim_id
            for claim_id, claim in current_claims.items()
            if evidence_id in set(_reference_values(claim, (), ("evidence_ids",)))
        }
        if _evidence_kind(receipt) in SOURCE_EVIDENCE_KINDS:
            source = receipt.get("source") if isinstance(receipt.get("source"), dict) else receipt
            path, _ = _artifact_reference(source)
            if path:
                receipt_paths[evidence_id] = path
        if receipt.get("__valid__") is not True or _incremental_receipt_expired(receipt):
            seeds.update(receipt_claims[evidence_id] & all_claims)

    changed_paths: set[str] = set()
    removed_paths: set[str] = set()
    added_paths: set[str] = set()
    if isinstance(inventory_diff, Mapping):
        raw_changed = inventory_diff.get("changed", [])
        if isinstance(raw_changed, list):
            changed_paths = {
                path
                for item in raw_changed
                if isinstance(item, dict) and (path := _identifier(item, "path")) is not None
            }
        raw_removed = inventory_diff.get("removed", [])
        if isinstance(raw_removed, list):
            removed_paths = {value for value in raw_removed if isinstance(value, str) and value}
        raw_added = inventory_diff.get("added", [])
        if isinstance(raw_added, list):
            added_paths = {value for value in raw_added if isinstance(value, str) and value}
    material_paths = added_paths | changed_paths | removed_paths
    for path in sorted(material_paths):
        path_claims: set[str] = set()
        item_ids = {
            item_id
            for item in (prior_by_path.get(path), current_by_path.get(path))
            if item is not None
            and (item_id := _identifier(item, "id", "item_id")) is not None
        }
        owner_sections = {
            section_id
            for item_id in item_ids
            for section_id in prior_owners.get(item_id, set()) | current_owners.get(item_id, set())
        }
        direct_sections.update(owner_sections)
        for section_id in owner_sections:
            path_claims.update(claims_by_section.get(section_id, set()))
        for claim_id, units in claim_units.items():
            if units & item_ids:
                path_claims.add(claim_id)
        for evidence_id, evidence_path in receipt_paths.items():
            if evidence_path == path:
                path_claims.update(receipt_claims[evidence_id])
        for claim_id, claim in {**prior_claims, **current_claims}.items():
            if any(_evidence_path_and_hash(ref)[0] == path for ref in _evidence_refs(claim)):
                path_claims.add(claim_id)
        path_claims &= all_claims
        inventory_seed_ids.update(path_claims)
        if not path_claims:
            represented_item = prior_by_path.get(path) or current_by_path.get(path)
            terminal = _terminal_disposition(represented_item)[0] if represented_item else False
            if not terminal:
                rec.error(
                    f"incremental material inventory change {path!r} cannot be mapped to any claim dependency",
                    category="incomplete",
                )
                unmapped_paths.add(path)

    broad_inventory_change = bool(
        isinstance(inventory_diff, Mapping)
        and (
            inventory_diff.get("scope_changed") is True
            or inventory_diff.get("omissions_changed") is True
            or bool(inventory_diff.get("issue_ids_added"))
            or bool(inventory_diff.get("issue_ids_resolved"))
        )
    )
    if broad_inventory_change:
        inventory_seed_ids.update(prior_claims)
        direct_sections.update(prior_section_records)
        direct_sections.update(current_section_records)
    if isinstance(inventory_diff, Mapping) and inventory_diff.get("added"):
        for evidence_id, receipt in current_evidence.items():
            if _evidence_kind(receipt) == "negative_search":
                inventory_seed_ids.update(receipt_claims.get(evidence_id, set()) & all_claims)
    seeds.update(inventory_seed_ids)

    combined_reverse: dict[str, set[str]] = {claim_id: set() for claim_id in all_claims}
    for graph in (prior_reverse, current_reverse):
        for dependency_id, dependent_ids in graph.items():
            combined_reverse.setdefault(dependency_id, set()).update(dependent_ids)
    invalidated = set(seeds) & all_claims
    queue = sorted(invalidated)
    while queue:
        claim_id = queue.pop(0)
        for dependent_id in sorted(combined_reverse.get(claim_id, set())):
            if dependent_id not in invalidated:
                invalidated.add(dependent_id)
                queue.append(dependent_id)

    for claim_id in invalidated:
        for claim in (prior_claims.get(claim_id), current_claims.get(claim_id)):
            if claim is None:
                continue
            section_id = _identifier(claim, "section_id")
            if section_id:
                direct_sections.add(section_id)
            for item_id in _reference_values(
                claim, ("item_id", "unit_id"), ("item_ids", "unit_ids")
            ):
                direct_sections.update(prior_owners.get(item_id, set()))
                direct_sections.update(current_owners.get(item_id, set()))

    invalidated_edges: set[str] = set()
    for label, edges in (("prior", prior_edges), ("current", current_edges)):
        seen_edge_ids: set[str] = set()
        for index, edge in enumerate(edges):
            if not isinstance(edge, dict):
                rec.error(f"incremental {label} edge {index} is not an object", category="incomplete")
                continue
            edge_id = _identifier(edge, "id", "edge_id")
            if not edge_id or edge_id in seen_edge_ids:
                rec.error(
                    f"incremental {label} edges ledger has invalid/duplicate id {edge_id!r}",
                    category="incomplete",
                )
                continue
            seen_edge_ids.add(edge_id)
            source, target = _edge_endpoint_ids(edge)
            if _incremental_edge_claim_ids(edge) & invalidated or source in direct_sections or target in direct_sections:
                invalidated_edges.add(edge_id)

    return {
        "claim_ids": sorted(invalidated),
        "section_ids": sorted(direct_sections),
        "edge_ids": sorted(invalidated_edges),
        "semantic_changed_claim_ids": sorted(semantic_changed),
        "disputed_claim_ids": sorted(disputed & set(prior_claims) & set(current_claims)),
        "current_disputed_claim_ids": sorted(
            current_disputed & set(prior_claims) & set(current_claims)
        ),
        "seed_claim_ids": sorted(seeds & all_claims),
        "unmapped_inventory_paths": sorted(unmapped_paths),
        "graphs_valid": prior_graph_valid and current_graph_valid,
    }


def _incremental_section_reclosed(
    section: Mapping[str, Any],
    snapshot_id: str | None,
    target_profile: str,
) -> bool:
    required_lanes = (
        {"anatomy", "physiology", "contrast"}
        if target_profile in {"deep", "assurance"}
        else {"anatomy", "physiology"}
    )
    floor = 3 if target_profile == "assurance" else 2
    rank = {"I0": 0, "I1": 1, "I2": 2, "I3": 3, "I3+": 3}
    units = set(_reference_values(section, (), ("item_ids", "inventory_items", "owns")))
    closed_lanes: set[str] = set()
    for record in _list_field(section, ("passes", "examinations")):
        if not isinstance(record, dict):
            continue
        lane = (_identifier(record, "lane", "mode", "kind") or "").lower()
        intensity = (_identifier(record, "intensity", "inspection_intensity") or "I0").upper()
        pass_units = set(_reference_values(record, (), ("unit_ids", "item_ids")))
        if (
            lane in required_lanes
            and record.get("closure_pass") is True
            and _identifier(record, "snapshot_id") == snapshot_id
            and rank.get(intensity, -1) >= floor
            and pass_units == units
            and _identifier(record, "sealed_at") is not None
        ):
            closed_lanes.add(lane)
    return closed_lanes == required_lanes


def _incremental_retained_claim_revalidated(
    claim_id: str,
    claim: Mapping[str, Any] | None,
    sections: Mapping[str, Any],
    evidence: Mapping[str, Mapping[str, Any]],
    snapshot_id: str | None,
    target_profile: str,
) -> bool:
    if (
        claim is None
        or claim.get("__gate_valid__") is not True
        or _identifier(claim, "snapshot_id") != snapshot_id
    ):
        return False
    evidence_ids = _reference_values(claim, (), ("evidence_ids",))
    if claim.get("material") is True and not evidence_ids:
        return False
    for evidence_id in evidence_ids:
        receipt = evidence.get(evidence_id)
        if (
            receipt is None
            or receipt.get("__valid__") is not True
            or _identifier(receipt, "snapshot_id") != snapshot_id
            or claim_id not in set(_reference_values(receipt, ("claim_id",), ("claim_ids",)))
        ):
            return False
    section_id = _identifier(claim, "section_id")
    raw_sections = sections.get("sections", []) if isinstance(sections, Mapping) else []
    section = next(
        (
            value
            for value in raw_sections
            if isinstance(value, dict) and _identifier(value, "id", "section_id") == section_id
        ),
        None,
    ) if isinstance(raw_sections, list) else None
    return bool(
        section is not None
        and _incremental_section_reclosed(section, snapshot_id, target_profile)
    )


def _incremental_gates(
    run_dir: Path,
    run: Mapping[str, Any],
    snapshot: Mapping[str, Any],
    inventory: Mapping[str, Any],
    current_claims: Sequence[Mapping[str, Any]],
    rec: _Recorder,
    *,
    current_sections: Mapping[str, Any] | None = None,
    current_edges: Sequence[Mapping[str, Any]] = (),
    current_disagreements: Sequence[Mapping[str, Any]] = (),
    current_evidence: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    if (_identifier(run, "profile") or "").lower() != "incremental":
        return {"applicable": False}
    current_snapshot = _identifier(snapshot, "snapshot_id", "id")
    baseline_snapshot = _identifier(run, "baseline_snapshot_id")
    if not baseline_snapshot or baseline_snapshot == current_snapshot:
        rec.error("incremental run requires a prior baseline_snapshot_id distinct from current", category="incomplete")
    incremental = run.get("incremental")
    if not isinstance(incremental, dict):
        rec.error("incremental run requires run.json incremental custody metadata", category="incomplete")
        incremental = {}
    baseline_profile = (_identifier(incremental, "baseline_profile") or "canon").lower()
    target_profile = (_identifier(incremental, "target_profile") or baseline_profile).lower()
    for label, value in (("baseline_profile", baseline_profile), ("target_profile", target_profile)):
        if value not in CANON_GRADE_PROFILES:
            rec.error(f"incremental {label} must be canon, deep, or assurance", category="incomplete")
    baseline_inventory: dict[str, Any] | None = None
    baseline_snapshot_document: dict[str, Any] | None = None
    baseline_inventory_path: Path | None = None
    baseline_snapshot_path: Path | None = None
    if baseline_snapshot:
        baseline_root = run_dir / "snapshots" / baseline_snapshot
        baseline_inventory_path = baseline_root / "inventory.json"
        baseline_snapshot_path = baseline_root / "snapshot.json"
        try:
            candidate_inventory = json.loads(baseline_inventory_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            rec.error(f"incremental baseline inventory is unavailable or malformed: {exc}", category="incomplete")
        else:
            if not isinstance(candidate_inventory, dict) or candidate_inventory.get("schema") != SCHEMAS["inventory.json"]:
                rec.error("incremental baseline inventory has the wrong schema", category="incomplete")
            else:
                baseline_inventory = candidate_inventory
        try:
            candidate_snapshot = json.loads(baseline_snapshot_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            rec.error(f"incremental baseline snapshot is unavailable or malformed: {exc}", category="incomplete")
        else:
            if not isinstance(candidate_snapshot, dict) or candidate_snapshot.get("schema") != SCHEMAS["snapshot.json"]:
                rec.error("incremental baseline snapshot has the wrong schema", category="incomplete")
            elif _identifier(candidate_snapshot, "snapshot_id", "id") != baseline_snapshot:
                rec.error("incremental baseline snapshot id does not match baseline_snapshot_id", category="incomplete")
            else:
                baseline_snapshot_document = candidate_snapshot

    prior_lock = incremental.get("prior_canon_lock", run.get("prior_canon_lock"))
    lock_ok = False
    lock_document, _ = _bound_json_artifact(
        run_dir,
        prior_lock,
        "incremental prior canon lock",
        CANON_LOCK_SCHEMA,
        rec,
    )
    if lock_document is not None:
        lock_ok = True
        required_scalar_fields = {
            "run_id": str,
            "profile": str,
            "validation_status": str,
            "strict_citations": bool,
            "validated_at": str,
            "finalized_at": str,
            "topology": (str, dict),
        }
        for field, expected_type in required_scalar_fields.items():
            if not isinstance(lock_document.get(field), expected_type):
                rec.error(f"incremental prior canon lock lacks load-bearing field {field!r}", category="incomplete")
                lock_ok = False
        for field in ("validated_at", "finalized_at"):
            raw_time = _identifier(lock_document, field)
            if not raw_time or _parse_time(raw_time) is None:
                rec.error(f"incremental prior canon lock {field} is not RFC3339", category="incomplete")
                lock_ok = False
        prior_run_id = _identifier(incremental, "prior_run_id")
        if not prior_run_id or _identifier(lock_document, "run_id") != prior_run_id:
            rec.error("incremental prior_run_id does not match the prior canon lock", category="incomplete")
            lock_ok = False
        lock_profile = (_identifier(lock_document, "profile") or "").lower()
        if lock_profile not in {baseline_profile, "incremental"}:
            rec.error("incremental baseline_profile does not match the prior canon lock", category="incomplete")
            lock_ok = False
        validator = lock_document.get("validator")
        if not isinstance(validator, dict) or not _identifier(validator, "version") or validator.get("coverage_schema") != COVERAGE_SCHEMA:
            rec.error("incremental prior canon lock lacks compatible validator custody", category="incomplete")
            lock_ok = False
        for field in ("draft", "canon", "coverage", "validation", "run", "snapshot", "inventory"):
            reference = lock_document.get(field)
            path_raw, digest = _artifact_reference(reference) if isinstance(reference, Mapping) else (None, None)
            if not path_raw or not digest or not SHA256_RE.fullmatch(digest):
                rec.error(f"incremental prior canon lock has incomplete {field} path/hash custody", category="incomplete")
                lock_ok = False
        for field in ("evidence_index", "universe", "publication_boundary"):
            if not isinstance(lock_document.get(field), dict) or not lock_document.get(field):
                rec.error(f"incremental prior canon lock lacks load-bearing object {field!r}", category="incomplete")
                lock_ok = False
        evidence_index = lock_document.get("evidence_index")
        if isinstance(evidence_index, dict) and not SHA256_RE.fullmatch(
            str(evidence_index.get("sha256", ""))
        ):
            rec.error("incremental prior canon lock evidence_index lacks sha256 custody", category="incomplete")
            lock_ok = False
        lock_snapshot = lock_document.get("snapshot")
        lock_snapshot_id = _identifier(lock_snapshot, "id", "snapshot_id") if isinstance(lock_snapshot, dict) else None
        if baseline_snapshot and lock_snapshot_id != baseline_snapshot:
            rec.error("incremental prior canon lock does not represent baseline_snapshot_id")
            lock_ok = False
        outer_represented = _identifier(prior_lock, "snapshot_id", "represented_snapshot_id") if isinstance(prior_lock, dict) else None
        if outer_represented and outer_represented != lock_snapshot_id:
            rec.error("incremental prior lock reference contradicts the lock document snapshot")
            lock_ok = False
        if lock_document.get("validation_status") not in {"CURRENT_CLOSED", "CURRENT_QUALIFIED"}:
            rec.error("incremental prior canon lock is not a publishable current lock", category="incomplete")
            lock_ok = False
        lock_inventory = lock_document.get("inventory")
        lock_inventory_id = _identifier(lock_inventory, "id", "inventory_id") if isinstance(lock_inventory, dict) else None
        baseline_inventory_id = _identifier(baseline_inventory, "inventory_id", "id") if baseline_inventory else None
        lock_inventory_hash = _identifier(lock_inventory, "sha256", "hash") if isinstance(lock_inventory, dict) else None
        if not baseline_inventory_id or lock_inventory_id != baseline_inventory_id:
            rec.error("incremental prior canon lock inventory does not match baseline inventory", category="incomplete")
            lock_ok = False
        try:
            baseline_inventory_hash = (
                _sha256_file(baseline_inventory_path) if baseline_inventory_path is not None else None
            )
        except OSError as exc:
            rec.error(f"incremental baseline inventory cannot be hashed: {exc}", category="incomplete")
            baseline_inventory_hash = None
        if (
            not lock_inventory_hash
            or not SHA256_RE.fullmatch(lock_inventory_hash)
            or baseline_inventory_hash != lock_inventory_hash
        ):
            rec.error("incremental prior canon lock does not hash-bind the baseline inventory", category="incomplete")
            lock_ok = False
        if baseline_snapshot_document is not None:
            snapshot_inventory = baseline_snapshot_document.get("inventory")
            bound_id = _identifier(snapshot_inventory, "id", "inventory_id") if isinstance(snapshot_inventory, dict) else None
            bound_hash = _identifier(snapshot_inventory, "sha256", "hash") if isinstance(snapshot_inventory, dict) else None
            if bound_id != baseline_inventory_id or bound_hash != baseline_inventory_hash:
                rec.error("incremental baseline snapshot does not hash-bind the copied baseline inventory", category="incomplete")
                lock_ok = False

    prior_claim_records: list[dict[str, Any]] = []
    prior_edge_records: list[dict[str, Any]] = []
    prior_disagreement_records: list[dict[str, Any]] = []
    prior_sections_document: dict[str, Any] = {}
    prior_run_document: dict[str, Any] | None = None
    prior_ledgers = incremental.get("prior_ledgers")
    required_ledgers = {
        "run.json",
        "scope.json",
        "snapshot.json",
        "inventory.json",
        "sections.json",
        "edges.jsonl",
        "claims.jsonl",
        "disagreements.jsonl",
    }
    if not isinstance(prior_ledgers, dict):
        rec.error("incremental run requires hash-bound prior_ledgers", category="incomplete")
        lock_ok = False
        prior_ledgers = {}
    lock_ledgers = lock_document.get("ledgers") if isinstance(lock_document, dict) else None
    if not isinstance(lock_ledgers, dict) or set(lock_ledgers) != required_ledgers:
        rec.error("incremental prior canon lock has an incomplete ledger hash set", category="incomplete")
        lock_ok = False
        lock_ledgers = {}
    if set(prior_ledgers) != required_ledgers:
        rec.error("incremental prior_ledgers must provide every finalizer ledger exactly once", category="incomplete")
        lock_ok = False
    for name in sorted(required_ledgers):
        reference = prior_ledgers.get(name)
        if not isinstance(reference, dict) or not _validate_run_artifact(
            run_dir, reference, f"incremental prior ledger {name}", rec
        ):
            lock_ok = False
            continue
        _, digest = _artifact_reference(reference)
        if digest != lock_ledgers.get(name):
            rec.error(f"incremental prior ledger {name} does not match prior lock custody", category="incomplete")
            lock_ok = False
            continue
        if name == "claims.jsonl":
            path_raw, _ = _artifact_reference(reference)
            path = _safe_relative(run_dir, path_raw, "incremental prior claims ledger", rec) if path_raw else None
            if path is None:
                continue
            try:
                raw_lines = path.read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeError) as exc:
                rec.error(f"incremental prior claims ledger cannot be read: {exc}")
                continue
            for line_number, raw_line in enumerate(raw_lines, 1):
                if not raw_line.strip():
                    continue
                try:
                    prior_claim = json.loads(raw_line)
                except json.JSONDecodeError as exc:
                    rec.error(f"incremental prior claims ledger line {line_number} is invalid JSON: {exc.msg}")
                    continue
                if not isinstance(prior_claim, dict) or prior_claim.get("schema") != LINE_SCHEMAS["claims.jsonl"]:
                    rec.error(f"incremental prior claims ledger line {line_number} has wrong schema")
                    continue
                prior_claim_records.append(prior_claim)
        elif name in {"edges.jsonl", "disagreements.jsonl"}:
            path_raw, _ = _artifact_reference(reference)
            path = _safe_relative(run_dir, path_raw, f"incremental prior {name} ledger", rec) if path_raw else None
            if path is None:
                continue
            try:
                raw_lines = path.read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeError) as exc:
                rec.error(f"incremental prior {name} ledger cannot be read: {exc}")
                lock_ok = False
                continue
            expected_schema = LINE_SCHEMAS[name]
            destination = prior_edge_records if name == "edges.jsonl" else prior_disagreement_records
            for line_number, raw_line in enumerate(raw_lines, 1):
                if not raw_line.strip():
                    continue
                try:
                    record = json.loads(raw_line)
                except json.JSONDecodeError as exc:
                    rec.error(
                        f"incremental prior {name} ledger line {line_number} is invalid JSON: {exc.msg}"
                    )
                    lock_ok = False
                    continue
                if not isinstance(record, dict) or record.get("schema") != expected_schema:
                    rec.error(f"incremental prior {name} ledger line {line_number} has wrong schema")
                    lock_ok = False
                    continue
                destination.append(record)
        elif name == "sections.json":
            path_raw, _ = _artifact_reference(reference)
            path = _safe_relative(run_dir, path_raw, "incremental prior sections ledger", rec) if path_raw else None
            if path is not None:
                try:
                    candidate_sections = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, UnicodeError, json.JSONDecodeError) as exc:
                    rec.error(f"incremental prior sections ledger cannot be parsed: {exc}")
                    lock_ok = False
                else:
                    if not isinstance(candidate_sections, dict) or candidate_sections.get("schema") != SCHEMAS["sections.json"]:
                        rec.error("incremental prior sections ledger has wrong schema")
                        lock_ok = False
                    else:
                        prior_sections_document = candidate_sections
        elif name == "run.json":
            path_raw, _ = _artifact_reference(reference)
            path = _safe_relative(run_dir, path_raw, "incremental prior run ledger", rec) if path_raw else None
            if path is not None:
                try:
                    candidate_run = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, UnicodeError, json.JSONDecodeError) as exc:
                    rec.error(f"incremental prior run ledger cannot be parsed: {exc}")
                    lock_ok = False
                else:
                    if not isinstance(candidate_run, dict) or candidate_run.get("schema") != SCHEMAS["run.json"]:
                        rec.error("incremental prior run ledger has wrong schema")
                        lock_ok = False
                    else:
                        prior_run_document = candidate_run
    if isinstance(lock_document, dict) and (_identifier(lock_document, "profile") or "").lower() == "incremental":
        if (
            prior_run_document is None
            or (_identifier(prior_run_document, "profile") or "").lower() != "incremental"
            or _effective_profile(prior_run_document) != baseline_profile
        ):
            rec.error(
                "incremental prior lock continuation does not bind the declared baseline inspection profile",
                category="incomplete",
            )
            lock_ok = False
    lock_snapshot = lock_document.get("snapshot") if isinstance(lock_document, dict) else None
    lock_snapshot_hash = _identifier(lock_snapshot, "sha256", "hash") if isinstance(lock_snapshot, dict) else None
    try:
        baseline_snapshot_hash = (
            _sha256_file(baseline_snapshot_path) if baseline_snapshot_path is not None else None
        )
    except OSError as exc:
        rec.error(f"incremental baseline snapshot cannot be hashed: {exc}", category="incomplete")
        baseline_snapshot_hash = None
    if (
        baseline_snapshot_document is None
        or not lock_snapshot_hash
        or not SHA256_RE.fullmatch(lock_snapshot_hash)
        or baseline_snapshot_hash != lock_snapshot_hash
    ):
        rec.error("incremental prior canon lock does not hash-bind the baseline snapshot", category="incomplete")
        lock_ok = False
    delta = incremental.get("delta")
    delta_ok = isinstance(delta, dict)
    if not delta_ok:
        rec.error("incremental run requires a machine-readable delta", category="incomplete")
        delta = {}
    inventory_diff = delta.get("inventory_diff") if isinstance(delta, dict) else None
    diff_document, _ = _bound_json_artifact(
        run_dir,
        inventory_diff,
        "incremental inventory diff",
        INVENTORY_DIFF_SCHEMA,
        rec,
    )
    if diff_document is None:
        rec.error("incremental run lacks a semantic current inventory diff", category="incomplete")
        delta_ok = False
    elif baseline_inventory is None:
        delta_ok = False
    else:
        from_snapshot = _identifier(diff_document, "from_snapshot_id")
        to_snapshot = _identifier(diff_document, "to_snapshot_id")
        if from_snapshot != baseline_snapshot or to_snapshot != current_snapshot:
            rec.error("incremental inventory diff snapshot endpoints do not match baseline/current snapshots")
            delta_ok = False
        from_value = diff_document.get("from")
        to_value = diff_document.get("to")
        from_inventory_id = _identifier(from_value, "inventory_id", "id") if isinstance(from_value, dict) else None
        to_inventory_id = _identifier(to_value, "inventory_id", "id") if isinstance(to_value, dict) else None
        if from_inventory_id != _identifier(baseline_inventory, "inventory_id", "id"):
            rec.error("incremental inventory diff does not start from the baseline inventory")
            delta_ok = False
        if to_inventory_id != _identifier(inventory, "inventory_id", "id"):
            rec.error("incremental inventory diff does not end at the closing inventory")
            delta_ok = False
        try:
            from ari_inventory import diff_inventories

            recomputed = diff_inventories(baseline_inventory, inventory)
        except (ImportError, TypeError, ValueError) as exc:
            rec.error(f"incremental inventory diff cannot be independently recomputed: {exc}")
            delta_ok = False
        else:
            semantic_fields = (
                "added",
                "changed",
                "from",
                "issue_ids_added",
                "issue_ids_resolved",
                "omissions_changed",
                "removed",
                "scope_changed",
                "stale",
                "summary",
                "to",
            )
            mismatched = [field for field in semantic_fields if diff_document.get(field) != recomputed.get(field)]
            if mismatched:
                rec.error(
                    f"incremental inventory diff does not match recomputed baseline/current delta: {mismatched!r}"
                )
                delta_ok = False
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
    ):
        value = delta.get(field) if isinstance(delta, dict) else None
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            rec.error(f"incremental delta requires {field} as an array", category="incomplete")
            delta_ok = False
        elif len(value) != len(set(value)):
            rec.error(f"incremental delta {field} contains duplicate ids", category="incomplete")
            delta_ok = False
    if delta.get("partition_complete") is not True or not _identifier(delta, "partition_basis"):
        rec.error("incremental claim partition requires partition_complete=true and a bounded partition_basis", category="incomplete")
        delta_ok = False
    if delta.get("runtime_ttl_expiry_checked") is not True:
        rec.error("incremental delta did not check runtime/external receipt expiry", category="incomplete")
        delta_ok = False
    retention = delta.get("retention_reasons")
    if not isinstance(retention, dict):
        rec.error("incremental delta requires retention_reasons", category="incomplete")
        delta_ok = False
    else:
        retained = delta.get("retained_claim_ids")
        if isinstance(retained, list):
            if set(retention) != set(retained) or not all(
                isinstance(reason, str) and reason.strip() for reason in retention.values()
            ):
                rec.error(
                    "incremental retention_reasons must give one non-empty reason per retained claim",
                    category="incomplete",
                )
                delta_ok = False
    prior_claim_map: dict[str, Mapping[str, Any]] = {}
    for claim in prior_claim_records:
        claim_id = _identifier(claim, "id", "claim_id")
        if not claim_id or not CLAIM_ID_RE.fullmatch(claim_id) or claim_id in prior_claim_map:
            rec.error(f"incremental prior claim ledger has invalid or duplicate claim id {claim_id!r}")
            delta_ok = False
        else:
            prior_claim_map[claim_id] = claim
    current_claim_map: dict[str, Mapping[str, Any]] = {}
    for claim in current_claims:
        claim_id = _identifier(claim, "id", "claim_id")
        if claim_id and CLAIM_ID_RE.fullmatch(claim_id) and claim_id not in current_claim_map:
            current_claim_map[claim_id] = claim
        else:
            rec.error(f"incremental current claim ledger has invalid or duplicate claim id {claim_id!r}")
            delta_ok = False
    categories = {
        name: set(delta.get(name, [])) if isinstance(delta.get(name), list) else set()
        for name in (
            "added_claim_ids",
            "removed_claim_ids",
            "changed_claim_ids",
            "revived_claim_ids",
            "stale_claim_ids",
            "disputed_claim_ids",
            "retained_claim_ids",
        )
    }
    prior_partition_names = (
        "removed_claim_ids",
        "changed_claim_ids",
        "stale_claim_ids",
        "disputed_claim_ids",
        "retained_claim_ids",
    )
    current_partition_names = (
        "added_claim_ids",
        "changed_claim_ids",
        "revived_claim_ids",
        "disputed_claim_ids",
        "retained_claim_ids",
    )

    def partition_check(names: Sequence[str], expected: set[str], label: str) -> None:
        nonlocal delta_ok
        seen_partition: set[str] = set()
        overlaps: set[str] = set()
        for name in names:
            overlaps.update(seen_partition & categories[name])
            seen_partition.update(categories[name])
        if overlaps or seen_partition != expected:
            rec.error(
                f"incremental {label} claim partition is not exhaustive/disjoint "
                f"(overlap={sorted(overlaps)!r}, missing={sorted(expected - seen_partition)!r}, extra={sorted(seen_partition - expected)!r})",
                category="incomplete",
            )
            delta_ok = False

    partition_check(prior_partition_names, set(prior_claim_map), "prior")
    partition_check(current_partition_names, set(current_claim_map), "current")
    for name in ("changed_claim_ids", "disputed_claim_ids", "retained_claim_ids"):
        if not categories[name].issubset(set(prior_claim_map) & set(current_claim_map)):
            rec.error(f"incremental {name} must reference claims present in both baselines", category="incomplete")
            delta_ok = False
    if not categories["added_claim_ids"].isdisjoint(prior_claim_map):
        rec.error("incremental added_claim_ids contains prior claims", category="incomplete")
        delta_ok = False
    if not categories["revived_claim_ids"].isdisjoint(prior_claim_map):
        rec.error("incremental revived_claim_ids contains prior-baseline claims", category="incomplete")
        delta_ok = False
    if not (categories["removed_claim_ids"] | categories["stale_claim_ids"]).isdisjoint(current_claim_map):
        rec.error("incremental removed/stale claims still appear in the current ledger", category="incomplete")
        delta_ok = False

    for claim_id in categories["retained_claim_ids"]:
        if claim_id in prior_claim_map and claim_id in current_claim_map and _incremental_claim_semantics(prior_claim_map[claim_id]) != _incremental_claim_semantics(current_claim_map[claim_id]):
            rec.error(f"incremental retained claim {claim_id} changed semantically", category="incomplete")
            delta_ok = False
    for claim_id in categories["changed_claim_ids"]:
        if claim_id in prior_claim_map and claim_id in current_claim_map and _incremental_claim_semantics(prior_claim_map[claim_id]) == _incremental_claim_semantics(current_claim_map[claim_id]):
            rec.error(f"incremental changed claim {claim_id} has no semantic delta", category="incomplete")
            delta_ok = False

    current_sections_document = current_sections if isinstance(current_sections, Mapping) else {}
    current_evidence_map = current_evidence if isinstance(current_evidence, Mapping) else {}
    derived = _derive_incremental_invalidation(
        prior_claim_map,
        current_claim_map,
        prior_sections_document,
        current_sections_document,
        prior_edge_records,
        current_edges,
        prior_disagreement_records,
        current_disagreements,
        baseline_inventory,
        inventory,
        diff_document,
        current_evidence_map,
        rec,
    )
    if not derived["graphs_valid"] or derived["unmapped_inventory_paths"]:
        delta_ok = False
    for field, expected in (
        ("invalidated_claim_ids", set(derived["claim_ids"])),
        ("invalidated_section_ids", set(derived["section_ids"])),
        ("invalidated_edge_ids", set(derived["edge_ids"])),
    ):
        declared_raw = delta.get(field)
        declared = set(declared_raw) if isinstance(declared_raw, list) else set()
        if declared != expected:
            rec.error(
                f"incremental {field} is not the exact validator-derived impact set "
                f"(missing={sorted(expected - declared)!r}, extra={sorted(declared - expected)!r})",
                category="incomplete",
            )
            delta_ok = False

    expected_disputed = set(derived["current_disputed_claim_ids"])
    expected_changed = set(derived["semantic_changed_claim_ids"]) - expected_disputed
    if categories["disputed_claim_ids"] != expected_disputed:
        rec.error(
            "incremental disputed_claim_ids is not the exact current disputed-claim set",
            category="incomplete",
        )
        delta_ok = False
    if categories["changed_claim_ids"] != expected_changed:
        rec.error(
            "incremental changed_claim_ids is not the exact semantic-change set after disputed-claim classification",
            category="incomplete",
        )
        delta_ok = False

    prior_history_ids: set[str] = set()
    if (
        isinstance(prior_run_document, Mapping)
        and (_identifier(prior_run_document, "profile") or "").lower() == "incremental"
    ):
        prior_incremental = prior_run_document.get("incremental")
        prior_delta = prior_incremental.get("delta") if isinstance(prior_incremental, Mapping) else None
        if isinstance(prior_delta, Mapping):
            prior_history_ids.update(
                _reference_values(
                    prior_delta,
                    (),
                    ("removed_claim_ids", "stale_claim_ids"),
                )
            )
    current_only_ids = set(current_claim_map) - set(prior_claim_map)
    expected_revived = {
        claim_id
        for claim_id in current_only_ids
        if (
            revival_id := _identifier(current_claim_map[claim_id], "revival_of_claim_id")
        )
        is not None
        and revival_id in prior_history_ids
    }
    unproved_revival_ids = {
        claim_id
        for claim_id in current_only_ids
        if _identifier(current_claim_map[claim_id], "revival_of_claim_id") is not None
        and claim_id not in expected_revived
    }
    for claim_id in sorted(unproved_revival_ids):
        rec.error(
            f"incremental current-only claim {claim_id} asserts revival without custody-bound prior stale/removal history",
            category="incomplete",
        )
        delta_ok = False
    expected_added = current_only_ids - expected_revived
    if categories["revived_claim_ids"] != expected_revived:
        rec.error(
            "incremental revived_claim_ids is not the exact custody-proven revival set",
            category="incomplete",
        )
        delta_ok = False
    if categories["added_claim_ids"] != expected_added:
        rec.error(
            "incremental added_claim_ids is not the exact non-revival current-only set",
            category="incomplete",
        )
        delta_ok = False

    prior_only_ids = set(prior_claim_map) - set(current_claim_map)
    removed_paths = {
        value
        for value in (diff_document.get("removed", []) if isinstance(diff_document, Mapping) else [])
        if isinstance(value, str) and value
    }
    prior_item_paths = {
        item_id: path
        for item in (baseline_inventory.get("items", []) if isinstance(baseline_inventory, Mapping) else [])
        if isinstance(item, Mapping)
        and (item_id := _identifier(item, "id", "item_id")) is not None
        and (path := _identifier(item, "path")) is not None
    }

    def claim_bound_paths(claim: Mapping[str, Any]) -> set[str]:
        paths = set(
            _reference_values(
                claim,
                ("path", "subject_path"),
                ("paths", "subject_paths"),
            )
        )
        for item_id in _reference_values(
            claim, ("item_id", "unit_id"), ("item_ids", "unit_ids")
        ):
            if item_id in prior_item_paths:
                paths.add(prior_item_paths[item_id])
        for reference in _evidence_refs(claim):
            path, _ = _evidence_path_and_hash(reference)
            if path:
                paths.add(path)
        return paths

    superseded_with_current_negative_proof: set[str] = set()
    for current_id, claim in current_claim_map.items():
        superseded_ids = set(
            _reference_values(
                claim,
                ("supersedes_claim_id",),
                ("supersedes_claim_ids",),
            )
        )
        negative_receipts = [
            current_evidence_map.get(evidence_id)
            for evidence_id in _reference_values(claim, (), ("evidence_ids",))
        ]
        if any(
            receipt is not None
            and receipt.get("__valid__") is True
            and _identifier(receipt, "snapshot_id") == current_snapshot
            and _evidence_kind(receipt) == "negative_search"
            and current_id
            in set(_reference_values(receipt, ("claim_id",), ("claim_ids",)))
            for receipt in negative_receipts
        ):
            superseded_with_current_negative_proof.update(superseded_ids)
    expected_removed = {
        claim_id
        for claim_id in prior_only_ids
        if (
            (bound_paths := claim_bound_paths(prior_claim_map[claim_id]))
            and bound_paths.issubset(removed_paths)
        )
        or claim_id in superseded_with_current_negative_proof
    }
    expected_stale = prior_only_ids - expected_removed
    if categories["removed_claim_ids"] != expected_removed:
        rec.error(
            "incremental removed_claim_ids is not the exact machine-proven removal set",
            category="incomplete",
        )
        delta_ok = False
    if categories["stale_claim_ids"] != expected_stale:
        rec.error(
            "incremental stale_claim_ids is not the exact unremoved prior-only set",
            category="incomplete",
        )
        delta_ok = False

    invalidated_retained = set(derived["claim_ids"]) & categories["retained_claim_ids"]
    for claim_id in sorted(invalidated_retained):
        if not _incremental_retained_claim_revalidated(
            claim_id,
            current_claim_map.get(claim_id),
            current_sections_document,
            current_evidence_map,
            current_snapshot,
            target_profile,
        ):
            rec.error(
                f"incremental invalidated claim {claim_id} was retained without fresh closing-snapshot evidence and required section passes",
                category="incomplete",
            )
            delta_ok = False

    current_section_records, _ = _incremental_section_index(
        current_sections_document, "current impact", rec
    )
    for section_id in sorted(set(derived["section_ids"]) & set(current_section_records)):
        if not _incremental_section_reclosed(
            current_section_records[section_id], current_snapshot, target_profile
        ):
            rec.error(
                f"incremental invalidated section {section_id} lacks fresh required closing-snapshot passes",
                category="incomplete",
            )
            delta_ok = False
    current_edge_map = {
        edge_id: edge
        for edge in current_edges
        if isinstance(edge, Mapping)
        and (edge_id := _identifier(edge, "id", "edge_id")) is not None
    }
    for edge_id in sorted(set(derived["edge_ids"]) & set(current_edge_map)):
        edge = current_edge_map[edge_id]
        source, target = _edge_endpoint_ids(edge)
        has_discrepancy = bool(
            _reference_values(
                edge,
                ("disagreement_id", "discrepancy_id"),
                ("disagreement_ids", "discrepancy_ids"),
            )
        )
        if _identifier(edge, "snapshot_id") != current_snapshot or not (
            _edge_reconciled(edge, source, target) or has_discrepancy
        ):
            rec.error(
                f"incremental invalidated edge {edge_id} is not re-closed at the current snapshot",
                category="incomplete",
            )
            delta_ok = False
    return {
        "applicable": True,
        "baseline_snapshot_id": baseline_snapshot,
        "current_snapshot_id": current_snapshot,
        "prior_lock_valid": lock_ok,
        "delta_complete": delta_ok,
        "derived_invalidation": derived,
    }


def _artifact_hashes(run_dir: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for name in (*SCHEMAS.keys(), *LINE_SCHEMAS.keys(), "CANON.draft.md"):
        path = run_dir / name
        if path.is_file():
            try:
                result[name] = _sha256_file(path)
            except OSError:
                pass
    return result


def input_tree_index(
    run_dir: Path,
    *,
    excluded_paths: Sequence[Path] = (),
) -> dict[str, str]:
    """Return validator inputs, excluding only named mutation-owned artifacts.

    Hidden ``*.tmp`` and ``*.ari-backup.*`` files are not categorically
    disposable: an examiner report or other sealed input may legitimately have
    either spelling. The finalizer supplies exact paths for its own same-parent
    stages/backups instead of weakening custody by filename pattern.
    """

    excluded = {"CANON.md", "canon.lock.json", "coverage.json", "validation.json"}
    root = run_dir.absolute()
    for item in excluded_paths:
        candidate = item if item.is_absolute() else run_dir / item
        try:
            excluded.add(candidate.absolute().relative_to(root).as_posix())
        except ValueError:
            continue
    result: dict[str, str] = {}
    directory_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )

    def scan_directory(descriptor: int, prefix: PurePosixPath) -> None:
        with os.scandir(descriptor) as iterator:
            entries = sorted(
                ((entry.name, entry.stat(follow_symlinks=False)) for entry in iterator),
                key=lambda item: item[0],
            )
        for name, info in entries:
            relative_path = prefix / name
            relative = relative_path.as_posix()
            if stat.S_ISLNK(info.st_mode):
                raise ValueError(f"validator input tree contains a symlink entry: {relative}")
            if stat.S_ISDIR(info.st_mode):
                child = os.open(name, directory_flags, dir_fd=descriptor)
                try:
                    opened = os.fstat(child)
                    directory_identity = (
                        info.st_dev,
                        info.st_ino,
                        info.st_mtime_ns,
                        info.st_ctime_ns,
                        info.st_nlink,
                    )
                    opened_identity = (
                        opened.st_dev,
                        opened.st_ino,
                        opened.st_mtime_ns,
                        opened.st_ctime_ns,
                        opened.st_nlink,
                    )
                    if opened_identity != directory_identity:
                        raise ValueError(f"validator input directory changed while opening: {relative}")
                    scan_directory(child, relative_path)
                    scanned = os.fstat(child)
                finally:
                    os.close(child)
                named_after = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
                scanned_identity = (
                    scanned.st_dev,
                    scanned.st_ino,
                    scanned.st_mtime_ns,
                    scanned.st_ctime_ns,
                    scanned.st_nlink,
                )
                named_identity = (
                    named_after.st_dev,
                    named_after.st_ino,
                    named_after.st_mtime_ns,
                    named_after.st_ctime_ns,
                    named_after.st_nlink,
                )
                if (
                    not stat.S_ISDIR(named_after.st_mode)
                    or scanned_identity != directory_identity
                    or named_identity != directory_identity
                ):
                    raise ValueError(f"validator input directory changed while scanning: {relative}")
                continue
            if not stat.S_ISREG(info.st_mode):
                raise ValueError(f"validator input tree contains a non-regular file: {relative}")
            if relative in excluded:
                named_after = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
                if (
                    not stat.S_ISREG(named_after.st_mode)
                    or (named_after.st_dev, named_after.st_ino) != (info.st_dev, info.st_ino)
                ):
                    raise ValueError(f"excluded mutation-owned file changed type: {relative}")
                continue
            file_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
            file_descriptor = os.open(name, file_flags, dir_fd=descriptor)
            try:
                before = os.fstat(file_descriptor)
                if not stat.S_ISREG(before.st_mode):
                    raise ValueError(f"validator input changed type while opening: {relative}")
                digest = hashlib.sha256()
                while True:
                    chunk = os.read(file_descriptor, 1024 * 1024)
                    if not chunk:
                        break
                    digest.update(chunk)
                after = os.fstat(file_descriptor)
            finally:
                os.close(file_descriptor)
            named_after = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
            before_identity = (
                before.st_dev,
                before.st_ino,
                before.st_size,
                before.st_mtime_ns,
                before.st_ctime_ns,
            )
            after_identity = (
                after.st_dev,
                after.st_ino,
                after.st_size,
                after.st_mtime_ns,
                after.st_ctime_ns,
            )
            named_identity = (
                named_after.st_dev,
                named_after.st_ino,
                named_after.st_size,
                named_after.st_mtime_ns,
                named_after.st_ctime_ns,
            )
            if (
                before_identity != after_identity
                or before_identity != named_identity
                or not stat.S_ISREG(named_after.st_mode)
            ):
                raise ValueError(f"validator input changed while hashing: {relative}")
            result[relative] = digest.hexdigest()

    root_descriptor = os.open(run_dir, directory_flags)
    try:
        root_identity = os.fstat(root_descriptor)
        root_tuple = (
            root_identity.st_dev,
            root_identity.st_ino,
            root_identity.st_mtime_ns,
            root_identity.st_ctime_ns,
            root_identity.st_nlink,
        )
        scan_directory(root_descriptor, PurePosixPath())
        scanned_root = os.fstat(root_descriptor)
        named_root = os.stat(run_dir, follow_symlinks=False)
        scanned_root_tuple = (
            scanned_root.st_dev,
            scanned_root.st_ino,
            scanned_root.st_mtime_ns,
            scanned_root.st_ctime_ns,
            scanned_root.st_nlink,
        )
        named_root_tuple = (
            named_root.st_dev,
            named_root.st_ino,
            named_root.st_mtime_ns,
            named_root.st_ctime_ns,
            named_root.st_nlink,
        )
        if (
            not stat.S_ISDIR(named_root.st_mode)
            or scanned_root_tuple != root_tuple
            or named_root_tuple != root_tuple
        ):
            raise ValueError("validator input root changed while scanning")
    finally:
        os.close(root_descriptor)
    return result


def input_tree_digest(index: Mapping[str, str]) -> str:
    return _sha256_bytes(
        json.dumps(index, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    )


_SUBMISSION_EXACT_EXCLUSIONS = {
    "CANON.md",
    "canon.lock.json",
    "coverage.json",
    "inventory.json",
    "run.json",
    "scope.json",
    "snapshot.json",
    "validation.json",
}
_SUBMISSION_PREFIX_EXCLUSIONS = (
    "diffs/",
    "external-roots/",
    "prior/",
    "snapshots/",
)


def submission_tree_index(
    run_dir: os.PathLike[str] | str, scope: Mapping[str, Any]
) -> dict[str, str]:
    """Return no-follow custody for authored material submitted to validation."""

    root = Path(run_dir).expanduser().resolve()
    excluded = set(_SUBMISSION_EXACT_EXCLUSIONS)
    publication = scope.get("publication")
    if isinstance(publication, Mapping):
        output_raw = _identifier(publication, "intended_output", "output_path")
        if output_raw:
            candidate = Path(output_raw).expanduser()
            candidate = (root / candidate).resolve(strict=False) if not candidate.is_absolute() else candidate.resolve(strict=False)
            if _is_within(candidate, root):
                excluded.add(candidate.relative_to(root).as_posix())
    return {
        path: digest
        for path, digest in input_tree_index(root).items()
        if path not in excluded
        and not any(path.startswith(prefix) for prefix in _SUBMISSION_PREFIX_EXCLUSIONS)
    }


def submission_tree_digest(index: Mapping[str, str]) -> str:
    return input_tree_digest(index)


def validate_run(
    run_dir: os.PathLike[str] | str,
    *,
    strict: bool = False,
    write_coverage: bool = True,
    project_root: os.PathLike[str] | str | None = None,
) -> ValidationResult:
    """Validate *run_dir* and optionally atomically emit ``coverage.json``.

    ``ok`` is true only for a current canon that may be finalized.  A qualified
    current canon is allowed only when the qualification is explicit in its
    artifacts; it is never silently promoted to ``CURRENT_CLOSED``.
    """

    directory = Path(run_dir).expanduser().resolve()
    rec = _Recorder()
    if not directory.is_dir():
        rec.error(f"run directory does not exist: {directory}")

    documents = {
        name: _load_json(directory / name, schema, rec)
        for name, schema in SCHEMAS.items()
    }
    lines = {
        name: _load_jsonl(directory / name, schema, rec)
        for name, schema in LINE_SCHEMAS.items()
    }
    draft_path = directory / "CANON.draft.md"
    if draft_path.is_file():
        try:
            canon_text = draft_path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            rec.error(f"cannot read CANON.draft.md: {exc}")
            canon_text = ""
    else:
        rec.error("missing required artifact: CANON.draft.md")
        canon_text = ""
    evidence_dir = directory / "evidence"
    if not evidence_dir.is_dir():
        rec.error("missing required evidence/ directory")

    run = documents["run.json"]
    scope = documents["scope.json"]
    snapshot = documents["snapshot.json"]
    inventory_doc = documents["inventory.json"]
    sections_doc = documents["sections.json"]
    profile = (_identifier(run, "profile") or "canon").lower()
    effective_profile = _effective_profile(run)
    full_profile = profile in FULL_PROFILES
    survey_profile = profile == "survey"
    _shape_and_binding_gates(
        directory, run, scope, snapshot, inventory_doc, sections_doc, full_profile, rec
    )
    methodology_coverage = _methodology_update_gate(directory, run, full_profile, rec)
    root = _project_root(
        directory,
        Path(project_root).expanduser() if project_root is not None else None,
        run,
        scope,
        snapshot,
    )
    bound_root = _project_root(directory, None, run, scope, snapshot)
    if project_root is not None and root != bound_root:
        rec.error(
            f"explicit project root {root} does not match snapshot-bound root {bound_root}"
        )
    items = _inventory_items(inventory_doc, rec)
    if full_profile and not items:
        rec.error("canon-grade run has an empty inventory universe", category="incomplete")
    _snapshot_inventory_binding(directory, snapshot, inventory_doc, rec)
    snapshot_entries = _snapshot_entries(snapshot, rec)
    if not snapshot_entries:
        snapshot_entries = _entries_from_inventory(items, rec)
    _snapshot_inventory_entry_check(items, snapshot_entries, rec)
    freshness_state, current_snapshot = _freshness(root, snapshot, snapshot_entries, rec)
    live_inventory_files, live_inventory_doc = _live_inventory_check(
        root, directory, run, inventory_doc, scope, rec
    )
    readiness_coverage = _readiness_gate(
        directory, run, scope, snapshot, live_inventory_doc, full_profile, rec
    )
    snapshot_map = {str(entry["path"]): str(entry["sha256"]) for entry in snapshot_entries}
    snapshot_id = _identifier(snapshot, "snapshot_id", "id")

    section_records = _sections(sections_doc, rec)
    anomaly_coverage = _inventory_anomalies(inventory_doc, sections_doc, rec)
    topology_value = run.get("topology")
    run_topology = (
        topology_value.strip().lower()
        if isinstance(topology_value, str)
        else (_identifier(topology_value, "mode", "name") or "").lower()
        if isinstance(topology_value, dict)
        else ""
    )
    canon_structure = _canon_structure(canon_text, run, snapshot, full_profile, rec)
    evidence_receipts, evidence_file_index = _load_evidence_receipts(
        directory,
        root,
        snapshot_map,
        {str(item["path"]) for item in items if isinstance(item.get("path"), str)},
        _identifier(inventory_doc, "universe_id"),
        snapshot_id,
        scope,
        rec,
    )

    disagreement_coverage, disagreement_ids, unresolved_disagreement_ids = _disagreements(
        lines["disagreements.jsonl"], canon_text, rec
    )
    claim_coverage, claim_ids, material_claim_ids = _claims(
        directory,
        root,
        snapshot_map,
        lines["claims.jsonl"],
        canon_text,
        disagreement_ids,
        unresolved_disagreement_ids,
        evidence_receipts,
        {str(section["__id__"]) for section in section_records},
        snapshot_id,
        full_profile,
        rec,
    )
    _disagreement_resolution_gate(
        lines["disagreements.jsonl"],
        {
            claim_id: claim
            for claim in lines["claims.jsonl"]
            if (claim_id := _identifier(claim, "id", "claim_id")) is not None
        },
        evidence_receipts,
        rec,
    )
    valid_terminal_ids = _terminal_disposition_integrity(
        items,
        sections_doc,
        scope,
        lines["claims.jsonl"],
        evidence_receipts,
        rec,
    )
    inventory_coverage = _ownership(
        items, section_records, sections_doc, valid_terminal_ids, rec
    )
    pass_coverage = _section_passes(
        directory,
        section_records,
        {
            claim_id: claim
            for claim in lines["claims.jsonl"]
            if (claim_id := _identifier(claim, "id", "claim_id")) is not None
        },
        evidence_receipts,
        {
            disagreement_id: disagreement
            for disagreement in lines["disagreements.jsonl"]
            if (
                disagreement_id := _identifier(
                    disagreement, "id", "disagreement_id", "unknown_id"
                )
            )
            is not None
        },
        unresolved_disagreement_ids,
        full_profile,
        survey_profile,
        _identifier(run, "run_id", "id"),
        snapshot_id,
        profile,
        effective_profile,
        run_topology,
        _identifier(run, "universe_id") or _identifier(sections_doc, "universe_id"),
        _identifier(inventory_doc, "inventory_id", "id"),
        rec,
    )
    represented_section_units = pass_coverage["applicable_units"]
    universe_applicable_units = inventory_coverage["total"] - inventory_coverage["reasoned_terminal_disposition"]
    pass_coverage["represented_section_units"] = represented_section_units
    pass_coverage["applicable_units"] = universe_applicable_units
    if represented_section_units != universe_applicable_units:
        rec.error(
            "section ownership representations attempted to shrink or expand the examination denominator",
            category="incomplete",
        )
    claim_map = {
        claim_id: claim
        for claim in lines["claims.jsonl"]
        if (claim_id := _identifier(claim, "id", "claim_id")) is not None
    }
    if full_profile:
        _incremental_reverse_claim_graph(claim_map, "current", rec)
    root_model_coverage = _root_model_gate(
        directory,
        scope,
        bound_root,
        lines["claims.jsonl"],
        evidence_receipts,
        rec,
    )
    disagreement_map = {
        disagreement_id: disagreement
        for disagreement in lines["disagreements.jsonl"]
        if (
            disagreement_id := _identifier(
                disagreement, "id", "disagreement_id", "unknown_id"
            )
        )
        is not None
    }
    surface_coverage = _canon_surface_gate(
        directory,
        canon_text,
        run,
        scope,
        sections_doc,
        claim_map,
        disagreement_map,
        unresolved_disagreement_ids,
        evidence_receipts,
        full_profile,
        rec,
    )
    edge_coverage = _edges(
        lines["edges.jsonl"],
        disagreement_ids,
        unresolved_disagreement_ids,
        section_records,
        sections_doc,
        items,
        claim_map,
        evidence_receipts,
        snapshot_id,
        full_profile,
        rec,
    )
    topology_coverage, scenario_coverage, saturation_coverage = _closure_inputs(
        directory,
        run,
        scope,
        sections_doc,
        {str(item["__id__"]) for item in items},
        {
            edge_id
            for edge in lines["edges.jsonl"]
            if (edge_id := _identifier(edge, "id", "edge_id")) is not None
        },
        evidence_receipts,
        snapshot_id,
        effective_profile,
        full_profile,
        rec,
    )
    if effective_profile == "assurance":
        assurance_units = {
            value
            for section in section_records
            for raw in _list_field(section, ("item_ids", "inventory_items", "owns"))
            if (value := raw if isinstance(raw, str) else _identifier(raw, "id", "item_id") if isinstance(raw, dict) else None)
            is not None
        }
        observed_units = set(scenario_coverage.get("observed_unit_ids", []))
        if observed_units != assurance_units:
            rec.error(
                "Assurance I3 is not self-attested: completed scenario execution evidence must cover every section unit exactly",
                category="incomplete",
            )
    incremental_coverage = _incremental_gates(
        directory,
        run,
        snapshot,
        inventory_doc,
        lines["claims.jsonl"],
        rec,
        current_sections=sections_doc,
        current_edges=lines["edges.jsonl"],
        current_disagreements=lines["disagreements.jsonl"],
        current_evidence=evidence_receipts,
    )
    _cross_reference_check(
        lines["claims.jsonl"],
        lines["edges.jsonl"],
        lines["disagreements.jsonl"],
        evidence_receipts,
        claim_ids,
        disagreement_ids,
        rec,
    )
    expected_canon_counts = {
        "disposition": (inventory_coverage["accounted_exactly_once"], inventory_coverage["total"]),
        "examination": (pass_coverage["units_at_required_intensity"], pass_coverage["applicable_units"]),
        "overlap": (
            0 if survey_profile else pass_coverage["sections_with_two_distinct_canon_grade_examiners"],
            0 if survey_profile else pass_coverage["total_sections"],
        ),
        "boundary": (
            edge_coverage["reconciled_from_both_endpoints"] + edge_coverage["linked_to_discrepancy"],
            edge_coverage["total"],
        ),
        "evidence": (claim_coverage["material_claims_meeting_state_gate"], claim_coverage["material"]),
        "validation": (scenario_coverage["completed_authorized"], scenario_coverage["planned_authorized"]),
        "citation": (claim_coverage["material_cited_in_canon"], claim_coverage["material"]),
        "saturation": (
            saturation_coverage["discoveries_integrated"],
            saturation_coverage["discoveries_yielded"],
        ),
        "freshness": (len(current_snapshot), len(snapshot_entries)),
    }
    reported_counts = canon_structure.get("reported_counts", {})
    if isinstance(reported_counts, dict):
        for dimension, (numerator, denominator) in expected_canon_counts.items():
            reported = reported_counts.get(dimension)
            if isinstance(reported, dict) and (
                reported.get("numerator") != numerator or reported.get("denominator") != denominator
            ):
                rec.error(
                    f"CANON.draft.md reports {dimension} as "
                    f"{reported.get('numerator')}/{reported.get('denominator')}, expected {numerator}/{denominator}",
                    category="incomplete",
                )
    uncited_blocks = (
        _strict_citations(canon_text, material_claim_ids, disagreement_ids, rec)
        if strict
        else 0
    )

    artifacts = _artifact_hashes(directory)
    try:
        custody_files = input_tree_index(directory)
    except (OSError, ValueError) as exc:
        rec.error(f"cannot build validator input custody index: {exc}")
        custody_files = {}
    run_state = (_identifier(run, "state", "status", "phase") or "").lower()
    if rec.blockers:
        status = "BLOCKED"
    elif rec.stale or freshness_state == "stale":
        status = "STALE"
    elif profile == "survey":
        status = "DRAFT"
    elif rec.incomplete:
        status = "PARTIAL"
    elif run_state in {"draft", "in_progress", "collecting"}:
        status = "DRAFT"
    elif rec.qualifications or freshness_state == "qualified":
        status = "CURRENT_QUALIFIED"
    else:
        status = "CURRENT_CLOSED"
    if status in {"CURRENT_CLOSED", "CURRENT_QUALIFIED"}:
        status_match = re.search(
            r"(?im)^\s*[-*]?\s*ARI status\s*:\s*`?([^`\n]+)",
            _visible_markdown(canon_text),
        )
        declared = _heading_key(status_match.group(1)) if status_match else ""
        expected_declared = "current closed" if status == "CURRENT_CLOSED" else "current qualified"
        if declared != expected_declared:
            rec.error(
                f"CANON.draft.md declares ARI status {declared!r}, expected {expected_declared!r}",
                category="incomplete",
            )
            status = "PARTIAL"
    evidence_index_digest = _sha256_bytes(
        json.dumps(evidence_file_index, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    )
    coverage_dimensions = {
        "disposition": {
            "numerator": inventory_coverage["accounted_exactly_once"],
            "denominator": inventory_coverage["total"],
        },
        "examination": {
            "numerator": pass_coverage["units_at_required_intensity"],
            "denominator": pass_coverage["applicable_units"],
        },
        "overlap": {
            "applicable": not survey_profile,
            "numerator": 0
            if survey_profile
            else pass_coverage["sections_with_two_distinct_canon_grade_examiners"],
            "denominator": 0 if survey_profile else pass_coverage["total_sections"],
            "required": not survey_profile,
        },
        "boundary": {
            "accounted_numerator": edge_coverage["reconciled_from_both_endpoints"]
            + edge_coverage["linked_to_discrepancy"],
            "reconciled_numerator": edge_coverage["reconciled_from_both_endpoints"],
            "denominator": edge_coverage["total"],
        },
        "evidence": {
            "numerator": claim_coverage["material_claims_meeting_state_gate"],
            "denominator": claim_coverage["material"],
        },
        "validation": {
            "applicable": not survey_profile,
            "numerator": scenario_coverage["completed_authorized"],
            "denominator": scenario_coverage["planned_authorized"],
            "explicit_zero_denominator": scenario_coverage["explicit"] == 1
            and scenario_coverage["planned_authorized"] == 0,
            "required": not survey_profile,
        },
        "citation": {
            "numerator": claim_coverage["material_cited_in_canon"],
            "denominator": claim_coverage["material"],
        },
        "saturation": {
            "applicable": not survey_profile,
            "numerator": saturation_coverage["discoveries_integrated"],
            "denominator": saturation_coverage["discoveries_yielded"],
            "zero_yield": saturation_coverage["zero_yield"],
            "methods": saturation_coverage["methods"],
            "required": not survey_profile,
        },
    }
    coverage: dict[str, Any] = {
        "schema": COVERAGE_SCHEMA,
        "run_id": _identifier(run, "run_id", "id"),
        "profile": profile,
        "status": status,
        "generated_at": _utc_now(),
        "strict_citations": strict,
        "project_root": str(root) if root is not None else None,
        "artifacts": {name: {"sha256": digest} for name, digest in sorted(artifacts.items())},
        "evidence_index": {
            "files": len(evidence_file_index),
            "receipts": len(evidence_receipts),
            "sha256": evidence_index_digest,
        },
        "input_custody": {
            "files": len(custody_files),
            "sha256": input_tree_digest(custody_files),
        },
        "coverage": coverage_dimensions,
        "denominators": {
            "snapshot": {
                "recorded_files": len(snapshot_entries),
                "current_files": len(current_snapshot),
                "live_inventory_hashed_files": len(live_inventory_files),
                "freshness": freshness_state,
            },
            "inventory": inventory_coverage,
            "inventory_anomalies": anomaly_coverage,
            "sections": pass_coverage,
            "edges": edge_coverage,
            "claims": claim_coverage,
            "disagreements_and_unknowns": disagreement_coverage,
            "canon_prose": {"material_blocks_without_citations": uncited_blocks},
            "topology_and_policy": topology_coverage,
            "validation_scenarios": scenario_coverage,
            "saturation": saturation_coverage,
            "incremental": incremental_coverage,
            "methodology_update": methodology_coverage,
            "readiness": readiness_coverage,
            "root_model": root_model_coverage,
            "canon_surfaces": surface_coverage,
            "canon_structure": canon_structure,
        },
        "qualifications": list(dict.fromkeys(rec.qualifications)),
        "blockers": list(dict.fromkeys(rec.blockers)),
        "incomplete": list(dict.fromkeys(rec.incomplete)),
        "stale_reasons": list(dict.fromkeys(rec.stale)),
        "validation": {
            "ok": status in {"CURRENT_CLOSED", "CURRENT_QUALIFIED"},
            "errors": list(dict.fromkeys(rec.errors)),
            "warnings": list(dict.fromkeys(rec.warnings)),
        },
    }
    validation_document: dict[str, Any] = {
        "schema": VALIDATION_SCHEMA,
        "run_id": coverage.get("run_id"),
        "status": coverage.get("status"),
        "generated_at": coverage.get("generated_at"),
        "strict_citations": strict,
        "ok": coverage["validation"]["ok"],
        "errors": coverage["validation"]["errors"],
        "warnings": coverage["validation"]["warnings"],
        "qualifications": coverage["qualifications"],
        "blockers": coverage["blockers"],
        "incomplete": coverage["incomplete"],
        "stale_reasons": coverage["stale_reasons"],
        "input_custody": coverage["input_custody"],
    }
    if write_coverage and directory.is_dir():
        try:
            _atomic_json(directory / "coverage.json", coverage)
            validation_document["coverage"] = {
                "path": "coverage.json",
                "sha256": _sha256_file(directory / "coverage.json"),
            }
            _atomic_json(directory / "validation.json", validation_document)
        except OSError as exc:
            rec.error(f"cannot atomically write coverage.json: {exc}")
            coverage["status"] = "BLOCKED"
            coverage["validation"]["ok"] = False
            coverage["validation"]["errors"] = list(dict.fromkeys(rec.errors))
    final_status = str(coverage["status"])
    return ValidationResult(
        status=final_status,
        ok=bool(coverage["validation"]["ok"]),
        coverage=coverage,
        errors=tuple(dict.fromkeys(rec.errors)),
        warnings=tuple(dict.fromkeys(rec.warnings)),
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Fail-closed validation for an Agentic Resonance Imaging run."
    )
    parser.add_argument("run_dir", nargs="?", default=".", help="ARI run directory (default: current directory)")
    parser.add_argument("--run-dir", "--run", dest="run_dir_option", help="ARI run directory (named form)")
    parser.add_argument("--project-root", "--root", dest="project_root", help="override the snapshot project root")
    parser.add_argument("--strict", action="store_true", help="reject material canon prose without ARI citations")
    parser.add_argument("--no-write", action="store_true", help="do not emit coverage.json")
    parser.add_argument("--json", action="store_true", help="print the complete coverage object")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    run_dir = args.run_dir_option or args.run_dir
    result = validate_run(
        run_dir,
        strict=args.strict,
        write_coverage=not args.no_write,
        project_root=args.project_root,
    )
    if args.json:
        print(json.dumps(result.coverage, indent=2, sort_keys=True, ensure_ascii=False))
    else:
        print(
            f"ARI_VALIDATE status={result.status} errors={len(result.errors)} "
            f"warnings={len(result.warnings)} coverage={Path(run_dir).resolve() / 'coverage.json'}"
        )
        for error in result.errors:
            print(f"ERROR: {error}", file=sys.stderr)
        for warning in result.warnings:
            print(f"WARNING: {warning}", file=sys.stderr)
    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
