#!/usr/bin/env python3
"""Offline integrity and portability checks for an installed ARI payload."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path, PurePosixPath
from typing import Any, Mapping, Sequence


MANIFEST_SCHEMA = "ari.payload-manifest.v1"
INSTALL_SCHEMA = "ari.install.v1"
EXECUTION_CUSTODY_SCHEMA = "ari.execution-custody.v1"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MARKDOWN_LINK_RE = re.compile(r"\[[^]]*\]\(([^)]+)\)")
REQUIRED = {
    "LICENSE.txt",
    "SKILL.md",
    "agents/openai.yaml",
    "assets/CANON.template.md",
    "assets/PACKET.template.md",
    "assets/REPORT.template.md",
    "references/AUTHORING_EXAMPLE.md",
    "references/CANON_CONTRACT.md",
    "references/EVIDENCE.md",
    "references/PORTABILITY.md",
    "references/PROTOCOL.md",
    "install.sh",
    "scripts/ari_derived.py",
    "scripts/ari_doctor.py",
    "scripts/ari_finalize.py",
    "scripts/ari_inventory.py",
    "scripts/ari_run.py",
    "scripts/ari_update_check.py",
    "scripts/ari_validate.py",
}


class DuplicateKeyError(ValueError):
    pass


class ExecutionCustodyError(ValueError):
    """Raised when the executing ARI payload cannot be sealed without ambiguity."""


def _object_no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateKeyError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _load_json(path: Path) -> Any:
    return json.loads(
        path.read_text(encoding="utf-8"), object_pairs_hook=_object_no_duplicates
    )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _canonical_json_bytes(value: Any) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        + "\n"
    ).encode("utf-8")


def _stable_regular_record(
    path: Path, label: str, *, capture_bytes: bool = False
) -> dict[str, Any]:
    """Hash one physical regular file and bind the identity observed around the read."""

    try:
        before = os.lstat(path)
    except OSError as exc:
        raise ExecutionCustodyError(f"cannot inspect {label}: {exc}") from exc
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
        raise ExecutionCustodyError(f"{label} must be a physical regular file")
    try:
        if capture_bytes:
            payload = path.read_bytes()
            digest = hashlib.sha256(payload).hexdigest()
        else:
            payload = None
            digest = _sha256(path)
        after = os.lstat(path)
    except OSError as exc:
        raise ExecutionCustodyError(f"cannot hash {label}: {exc}") from exc
    before_identity = (
        before.st_dev,
        before.st_ino,
        before.st_size,
        before.st_mtime_ns,
        before.st_ctime_ns,
        stat.S_IMODE(before.st_mode),
    )
    after_identity = (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
        after.st_ctime_ns,
        stat.S_IMODE(after.st_mode),
    )
    if before_identity != after_identity:
        raise ExecutionCustodyError(f"{label} changed while execution custody was captured")
    result = {
        "device": before.st_dev,
        "inode": before.st_ino,
        "mode": stat.S_IMODE(before.st_mode),
        "sha256": digest,
        "size": before.st_size,
    }
    if capture_bytes:
        result["_bytes"] = payload
    return result


def execution_custody(root: Path) -> dict[str, Any]:
    """Seal the exact manifest-declared payload and install metadata being executed.

    The result deliberately binds the physical root identity as well as current
    bytes.  A validator loaded from another installation, or an update/mutation
    performed after ``ari_run.py start``, therefore cannot silently close the
    earlier run.
    """

    requested = root.expanduser()
    if requested.is_symlink():
        raise ExecutionCustodyError("executing ARI skill root must not be a symlink")
    try:
        physical = requested.resolve(strict=True)
        root_before = os.lstat(physical)
    except OSError as exc:
        raise ExecutionCustodyError(f"cannot inspect executing ARI skill root: {exc}") from exc
    if not stat.S_ISDIR(root_before.st_mode):
        raise ExecutionCustodyError("executing ARI skill root must be a physical directory")

    manifest_path = physical / "payload.manifest.json"
    manifest_record = _stable_regular_record(
        manifest_path, "executing payload manifest", capture_bytes=True
    )
    try:
        manifest = json.loads(
            bytes(manifest_record.pop("_bytes")).decode("utf-8"),
            object_pairs_hook=_object_no_duplicates,
        )
    except (UnicodeError, json.JSONDecodeError, DuplicateKeyError) as exc:
        raise ExecutionCustodyError(f"cannot parse executing payload manifest: {exc}") from exc
    if not isinstance(manifest, Mapping):
        raise ExecutionCustodyError("executing payload manifest must be a JSON object")
    if set(manifest) != {"schema", "algorithm", "files"}:
        raise ExecutionCustodyError(
            "executing payload manifest must contain exactly schema, algorithm, and files"
        )
    if manifest.get("schema") != MANIFEST_SCHEMA or manifest.get("algorithm") != "sha256":
        raise ExecutionCustodyError("executing payload manifest identity is unsupported")
    files = manifest.get("files")
    if not isinstance(files, Mapping):
        raise ExecutionCustodyError("executing payload manifest files must be an object")

    payload_records: list[dict[str, Any]] = []
    for relative, declared_sha256 in sorted(files.items()):
        if not isinstance(relative, str) or not _safe_manifest_path(relative):
            raise ExecutionCustodyError(f"unsafe executing payload path: {relative!r}")
        if not isinstance(declared_sha256, str) or not SHA256_RE.fullmatch(declared_sha256):
            raise ExecutionCustodyError(f"invalid declared payload digest: {relative}")
        record = _stable_regular_record(
            physical.joinpath(*PurePosixPath(relative).parts),
            f"executing payload file {relative}",
        )
        payload_records.append(
            {
                "declared_sha256": declared_sha256,
                "mode": record["mode"],
                "path": relative,
                "sha256": record["sha256"],
                "size": record["size"],
            }
        )

    metadata_path = physical / ".ari-install.json"
    metadata_present = metadata_path.exists() or metadata_path.is_symlink()
    metadata_record: dict[str, Any] = {
        "path": ".ari-install.json",
        "present": metadata_present,
        "sha256": None,
    }
    if metadata_present:
        captured_metadata = _stable_regular_record(
            metadata_path, "executing ARI install metadata"
        )
        metadata_record.update(
            {
                "mode": captured_metadata["mode"],
                "sha256": captured_metadata["sha256"],
                "size": captured_metadata["size"],
            }
        )

    try:
        root_after = os.lstat(physical)
    except OSError as exc:
        raise ExecutionCustodyError(
            f"cannot recheck executing ARI skill root: {exc}"
        ) from exc
    root_before_identity = (
        root_before.st_dev,
        root_before.st_ino,
        stat.S_IMODE(root_before.st_mode),
    )
    root_after_identity = (
        root_after.st_dev,
        root_after.st_ino,
        stat.S_IMODE(root_after.st_mode),
    )
    if root_before_identity != root_after_identity:
        raise ExecutionCustodyError("executing ARI skill root changed while custody was captured")

    body: dict[str, Any] = {
        "install_metadata": metadata_record,
        "payload": {
            "basis": "payload-manifest-files",
            "file_count": len(payload_records),
            "records_sha256": hashlib.sha256(
                _canonical_json_bytes(payload_records)
            ).hexdigest(),
        },
        "payload_manifest": {
            "mode": manifest_record["mode"],
            "path": "payload.manifest.json",
            "sha256": manifest_record["sha256"],
            "size": manifest_record["size"],
        },
        "root": {
            "device": root_before.st_dev,
            "inode": root_before.st_ino,
            "mode": stat.S_IMODE(root_before.st_mode),
            "path": str(physical),
        },
        "schema": EXECUTION_CUSTODY_SCHEMA,
    }
    body["custody_sha256"] = hashlib.sha256(_canonical_json_bytes(body)).hexdigest()
    return body


def _safe_manifest_path(raw: str) -> bool:
    if not raw or "\\" in raw or raw.startswith("/"):
        return False
    candidate = PurePosixPath(raw)
    return not candidate.is_absolute() and ".." not in candidate.parts and "." not in candidate.parts


def _frontmatter(skill: Path, errors: list[str]) -> None:
    try:
        text = skill.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        errors.append(f"cannot read SKILL.md: {exc}")
        return
    if not text.startswith("---\n") or "\n---\n" not in text[4:]:
        errors.append("SKILL.md has malformed frontmatter")
        return
    raw = text[4:].split("\n---\n", 1)[0]
    keys: list[str] = []
    values: dict[str, str] = {}
    for line in raw.splitlines():
        key, separator, value = line.partition(":")
        if not separator:
            errors.append(f"SKILL.md has malformed frontmatter line: {line!r}")
            continue
        key = key.strip()
        if key in keys:
            errors.append(f"SKILL.md has duplicate frontmatter key: {key}")
        keys.append(key)
        values[key] = value.strip().strip('"')
    if set(keys) != {"name", "description"}:
        errors.append("SKILL.md frontmatter must contain only name and description")
    if values.get("name") != "ari":
        errors.append("SKILL.md name must be ari")
    if not values.get("description"):
        errors.append("SKILL.md description is empty")


def _references(root: Path, manifest_files: set[str], errors: list[str]) -> None:
    sources = ["SKILL.md", *(path for path in manifest_files if path.startswith("references/") and path.endswith(".md"))]
    for relative in sorted(sources):
        path = root / relative
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            errors.append(f"cannot read markdown reference source {relative}: {exc}")
            continue
        for target in MARKDOWN_LINK_RE.findall(text):
            if target.startswith("#") or "://" in target:
                continue
            target_path = target.split("#", 1)[0]
            resolved = (path.parent / target_path).resolve(strict=False)
            try:
                resolved.relative_to(root)
            except ValueError:
                errors.append(f"markdown link escapes payload: {relative} -> {target}")
                continue
            if not resolved.is_file():
                errors.append(f"markdown link target missing: {relative} -> {target}")


def _tree_entries(root: Path) -> tuple[set[str], set[str], set[str]]:
    files: set[str] = set()
    directories: set[str] = set()
    symlinks: set[str] = set()
    for current, names, filenames in os.walk(root, topdown=True, followlinks=False):
        base = Path(current)
        retained: list[str] = []
        for name in names:
            path = base / name
            relative = path.relative_to(root).as_posix()
            directories.add(relative)
            if path.is_symlink():
                symlinks.add(relative)
            else:
                retained.append(name)
        names[:] = retained
        for name in filenames:
            path = base / name
            relative = path.relative_to(root).as_posix()
            files.add(relative)
            if path.is_symlink():
                symlinks.add(relative)
    return files, directories, symlinks


def _expected_directories(entries: set[str]) -> set[str]:
    expected: set[str] = set()
    for entry in entries:
        parts = PurePosixPath(entry).parts[:-1]
        for length in range(1, len(parts) + 1):
            expected.add(PurePosixPath(*parts[:length]).as_posix())
    return expected


def diagnose(root: Path) -> dict[str, Any]:
    requested_root = root.expanduser()
    root_is_symlink = requested_root.is_symlink()
    root = requested_root.resolve(strict=False)
    errors: list[str] = []
    warnings: list[str] = []
    if root_is_symlink:
        errors.append("skill root must be a physical directory, not a symlink")
    manifest_path = root / "payload.manifest.json"
    if not manifest_path.is_file():
        return {
            "ok": False,
            "root": str(root),
            "files_checked": 0,
            "errors": ["payload.manifest.json is missing"],
            "warnings": [],
        }
    try:
        document = _load_json(manifest_path)
    except (OSError, UnicodeError, json.JSONDecodeError, DuplicateKeyError) as exc:
        return {
            "ok": False,
            "root": str(root),
            "files_checked": 0,
            "errors": [f"cannot parse payload.manifest.json: {exc}"],
            "warnings": [],
        }
    if not isinstance(document, dict):
        errors.append("payload manifest top level must be an object")
        files: dict[str, Any] = {}
    else:
        if set(document) != {"schema", "algorithm", "files"}:
            errors.append("payload manifest must contain exactly schema, algorithm, and files")
        if document.get("schema") != MANIFEST_SCHEMA:
            errors.append(f"payload manifest schema must be {MANIFEST_SCHEMA}")
        if document.get("algorithm") != "sha256":
            errors.append("payload manifest algorithm must be sha256")
        files = document.get("files", {})
        if not isinstance(files, dict):
            errors.append("payload manifest files must be an object")
            files = {}

    manifest_files = set(files)
    actual_files, actual_directories, actual_symlinks = _tree_entries(root)
    metadata_path = root / ".ari-install.json"
    metadata_present = metadata_path.exists() or metadata_path.is_symlink()
    actual_skills = sorted(
        entry for entry in actual_files if PurePosixPath(entry).name == "SKILL.md"
    )
    if actual_skills != ["SKILL.md"]:
        errors.append(
            "installed payload must contain exactly one root SKILL.md; "
            f"found={actual_skills}"
        )
    for control in ("payload.manifest.json", ".ari-install.json"):
        if control in actual_symlinks:
            errors.append(f"control file must not be a symlink: {control}")
    if metadata_present:
        allowed_files = manifest_files | {"payload.manifest.json", ".ari-install.json"}
        extra_files = sorted(actual_files - allowed_files)
        extra_directories = sorted(actual_directories - _expected_directories(allowed_files))
        if extra_files:
            errors.append(f"installed payload contains unknown files: {extra_files}")
        if extra_directories:
            errors.append(f"installed payload contains unknown directories: {extra_directories}")
    missing_required = sorted(REQUIRED - manifest_files)
    if missing_required:
        errors.append("payload manifest omits required files: " + ", ".join(missing_required))
    for relative, expected in sorted(files.items()):
        if not isinstance(relative, str) or not _safe_manifest_path(relative):
            errors.append(f"unsafe payload path: {relative!r}")
            continue
        if not isinstance(expected, str) or not SHA256_RE.fullmatch(expected):
            errors.append(f"invalid sha256 for payload path: {relative}")
            continue
        path = root.joinpath(*PurePosixPath(relative).parts)
        if path.is_symlink():
            errors.append(f"payload path must not be a symlink: {relative}")
        elif not path.is_file():
            errors.append(f"payload file is missing: {relative}")
        else:
            try:
                actual = _sha256(path)
            except OSError as exc:
                errors.append(f"cannot hash payload file {relative}: {exc}")
            else:
                if actual != expected:
                    errors.append(f"payload digest mismatch: {relative}")

    skill_entries = [relative for relative in manifest_files if relative == "SKILL.md" or relative.endswith("/SKILL.md")]
    if skill_entries != ["SKILL.md"]:
        errors.append("installed payload must contain exactly one root SKILL.md")
    _frontmatter(root / "SKILL.md", errors)
    _references(root, manifest_files, errors)

    for relative in sorted(path for path in manifest_files if path.endswith(".py")):
        try:
            source = (root / relative).read_text(encoding="utf-8")
            compile(source, relative, "exec")
        except (OSError, UnicodeError, SyntaxError) as exc:
            errors.append(f"Python syntax check failed for {relative}: {exc}")
    install = root / "install.sh"
    if install.is_file():
        try:
            result = subprocess.run(
                ["bash", "-n", str(install)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                timeout=10,
            )
        except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as exc:
            warnings.append(f"bash syntax check unavailable: {exc}")
        else:
            if result.returncode != 0:
                errors.append("install.sh failed bash -n syntax check")

    metadata = metadata_path
    if metadata_present:
        try:
            installed = _load_json(metadata)
        except (OSError, UnicodeError, json.JSONDecodeError, DuplicateKeyError) as exc:
            errors.append(f"cannot parse .ari-install.json: {exc}")
        else:
            if not isinstance(installed, dict) or installed.get("schema") != INSTALL_SCHEMA:
                errors.append(f".ari-install.json schema must be {INSTALL_SCHEMA}")
            elif installed.get("skill") != "ari":
                errors.append(".ari-install.json skill must be ari")
            recorded = installed.get("files")
            if isinstance(recorded, dict) and recorded != files:
                errors.append("install metadata file map differs from payload manifest")

    return {
        "ok": not errors,
        "root": str(root),
        "manifest_sha256": _sha256(manifest_path),
        "files_checked": len(files),
        "errors": errors,
        "warnings": warnings,
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Offline ARI skill payload integrity check.")
    parser.add_argument(
        "--skill-dir",
        default=str(Path(__file__).resolve().parents[1]),
        help="ARI skill directory (default: parent of this script)",
    )
    parser.add_argument("--json", action="store_true", help="print full JSON result")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    result = diagnose(Path(args.skill_dir))
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        status = "OK" if result["ok"] else "FAILED"
        print(
            f"ARI_DOCTOR {status} files={result['files_checked']} "
            f"errors={len(result['errors'])} warnings={len(result['warnings'])}"
        )
        for error in result["errors"]:
            print(f"ERROR: {error}", file=sys.stderr)
        for warning in result["warnings"]:
            print(f"WARNING: {warning}", file=sys.stderr)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
