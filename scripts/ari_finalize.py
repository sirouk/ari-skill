#!/usr/bin/env python3
"""Publish a validated ARI canon with atomic per-file writes and an exact-hash lock."""

from __future__ import annotations

import argparse
import datetime as _datetime
import hashlib
import json
import os
import secrets
import stat
import sys
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any, Mapping, Sequence

# Installed payload integrity treats every extra file as local drift. Prevent
# local module imports from creating __pycache__ inside the skill itself.
sys.dont_write_bytecode = True

from ari_validate import ValidationResult, input_tree_digest, input_tree_index, validate_run
from ari_inventory import scan_inventory


LOCK_SCHEMA = "ari.canon_lock.v1"
PUBLISHABLE_STATUSES = {"CURRENT_CLOSED", "CURRENT_QUALIFIED"}
VALIDATOR_VERSION = "ari-validator/1"


class FinalizationError(RuntimeError):
    """A canon could not be finalized without weakening a custody gate."""


def _utc_now() -> str:
    return _datetime.datetime.now(_datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _canonical_json(value: Mapping[str, Any]) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def _fsync_directory(path: Path) -> None:
    try:
        descriptor = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _directory_flags() -> int:
    return (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )


def _open_physical_directory(path: Path) -> tuple[int, tuple[tuple[int, int], ...]]:
    """Open every component without following links and record its identity."""

    if not path.is_absolute():
        raise FinalizationError(f"destination parent is not absolute: {path}")
    flags = _directory_flags()
    descriptor = os.open(path.anchor, flags)
    identities: list[tuple[int, int]] = []
    try:
        root_stat = os.fstat(descriptor)
        identities.append((root_stat.st_dev, root_stat.st_ino))
        for component in path.parts[1:]:
            next_descriptor = os.open(component, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_descriptor
            current = os.fstat(descriptor)
            identities.append((current.st_dev, current.st_ino))
        return descriptor, tuple(identities)
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise


class _BoundDirectory:
    """A stable directory handle plus a fail-closed physical ancestry seal."""

    def __init__(self, physical_path: Path) -> None:
        self.fd = -1
        self.path = physical_path
        try:
            self.fd, self.identities = _open_physical_directory(physical_path)
        except OSError as exc:
            raise FinalizationError(f"cannot bind destination parent {physical_path}: {exc}") from exc

    def verify(self) -> None:
        try:
            held = os.fstat(self.fd)
            descriptor, identities = _open_physical_directory(self.path)
        except OSError as exc:
            raise FinalizationError(
                f"destination parent ancestry changed or became unsafe: {self.path}: {exc}"
            ) from exc
        try:
            if identities != self.identities or (held.st_dev, held.st_ino) != self.identities[-1]:
                raise FinalizationError(f"destination parent identity changed: {self.path}")
        finally:
            os.close(descriptor)

    def close(self) -> None:
        if self.fd < 0:
            return
        try:
            os.close(self.fd)
        except OSError:
            pass
        self.fd = -1

    def __del__(self) -> None:
        self.close()


class _BoundPath(os.PathLike[str]):
    def __init__(self, directory: _BoundDirectory, name: str) -> None:
        if not name or name in {".", ".."} or "/" in name or (os.altsep and os.altsep in name):
            raise FinalizationError(f"unsafe destination leaf: {name!r}")
        self.directory = directory
        self.name = name
        self.path = directory.path / name

    def __fspath__(self) -> str:
        return str(self.path)

    @property
    def parent(self) -> Path:
        return self.directory.path

    def child(self, name: str) -> "_BoundPath":
        return _BoundPath(self.directory, name)

    def verify(self) -> None:
        self.directory.verify()

    def lstat(self) -> os.stat_result | None:
        self.verify()
        try:
            return os.stat(self.name, dir_fd=self.directory.fd, follow_symlinks=False)
        except FileNotFoundError:
            return None

    def exists(self) -> bool:
        return self.lstat() is not None

    def read_bytes(self) -> bytes:
        self.verify()
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(self.name, flags, dir_fd=self.directory.fd)
        except OSError as exc:
            raise FinalizationError(f"cannot open destination safely: {self.path}: {exc}") from exc
        try:
            before = os.fstat(descriptor)
            if not stat.S_ISREG(before.st_mode):
                raise FinalizationError(f"destination is not a regular file: {self.path}")
            chunks: list[bytes] = []
            while True:
                chunk = os.read(descriptor, 1024 * 1024)
                if not chunk:
                    break
                chunks.append(chunk)
            after = os.fstat(descriptor)
            if (
                before.st_dev,
                before.st_ino,
                before.st_size,
                before.st_mtime_ns,
            ) != (
                after.st_dev,
                after.st_ino,
                after.st_size,
                after.st_mtime_ns,
            ):
                raise FinalizationError(f"destination changed while being read: {self.path}")
            return b"".join(chunks)
        finally:
            os.close(descriptor)

    def digest(self) -> str:
        return _sha256_bytes(self.read_bytes())


class _StagedFile(os.PathLike[str]):
    def __init__(self, destination: _BoundPath, name: str) -> None:
        self.destination = destination
        self.name = name
        self.path = destination.parent / name

    def __fspath__(self) -> str:
        return str(self.path)

    def unlink(self) -> None:
        self.destination.verify()
        os.unlink(self.name, dir_fd=self.destination.directory.fd)


def _prepare_bound_path(
    value: os.PathLike[str] | str,
    *,
    create_parent: bool = True,
) -> _BoundPath:
    lexical = Path(os.path.abspath(os.path.expanduser(str(value))))
    # Directory creation precedes the ancestry seal. No artifact bytes are
    # written until the physical chain is bound and subsequently rechecked.
    if create_parent:
        lexical.parent.mkdir(parents=True, exist_ok=True)
    elif not lexical.parent.is_dir():
        raise FinalizationError(
            f"frozen intended output parent must already exist before finalization: {lexical.parent}"
        )
    try:
        physical_parent = lexical.parent.resolve(strict=True)
    except OSError as exc:
        raise FinalizationError(f"cannot resolve destination parent {lexical.parent}: {exc}") from exc
    return _BoundPath(_BoundDirectory(physical_parent), lexical.name)


def _frozen_output_hint(run_dir: Path) -> str:
    """Read only the destination hint; validation later proves these bytes."""

    try:
        scope = json.loads((run_dir / "scope.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise FinalizationError(f"cannot read frozen intended output from scope.json: {exc}") from exc
    publication = scope.get("publication") if isinstance(scope, dict) else None
    intended = publication.get("intended_output") if isinstance(publication, dict) else None
    if not isinstance(intended, str) or not intended or not Path(intended).is_absolute():
        raise FinalizationError("scope.json lacks an absolute frozen publication intended_output")
    return intended


def _destination_candidate_without_creation(value: os.PathLike[str] | str) -> Path:
    """Canonicalize a destination spelling without creating any ancestor."""

    lexical = Path(os.path.abspath(os.path.expanduser(str(value))))
    try:
        parent = lexical.parent.resolve(strict=True)
    except OSError:
        # resolve(strict=False) is read-only and provides a stable comparison
        # spelling even when the proposed parent does not exist.
        return lexical.resolve(strict=False)
    return parent / lexical.name


def _stage_bytes(destination: _BoundPath, data: bytes) -> _StagedFile:
    destination.verify()
    for _ in range(1000):
        name = f".{destination.name}.{secrets.token_hex(12)}.tmp"
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        try:
            descriptor = os.open(name, flags, 0o600, dir_fd=destination.directory.fd)
        except FileExistsError:
            continue
        staged = _StagedFile(destination, name)
        break
    else:
        raise FinalizationError(f"cannot allocate a unique staging file for {destination.path}")
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        destination.verify()
        return staged
    except BaseException:
        try:
            staged.unlink()
        except (FileNotFoundError, FinalizationError):
            pass
        raise


def _publish_staged(staged: _StagedFile, destination: _BoundPath, *, force: bool) -> None:
    """Publish *staged* atomically, with an atomic no-clobber path by default."""

    if staged.destination.directory is not destination.directory:
        raise FinalizationError("staged file and destination do not share the bound parent")
    destination.verify()
    descriptor = destination.directory.fd
    if force:
        os.replace(staged.name, destination.name, src_dir_fd=descriptor, dst_dir_fd=descriptor)
    else:
        try:
            # link(2) is an atomic create-if-absent operation on one filesystem.
            os.link(
                staged.name,
                destination.name,
                src_dir_fd=descriptor,
                dst_dir_fd=descriptor,
                follow_symlinks=False,
            )
        except FileExistsError as exc:
            raise FinalizationError(
                f"refusing to replace existing file without --force: {destination.path}"
            ) from exc
        else:
            staged.unlink()
    os.fsync(descriptor)
    destination.verify()


def _rollback_published(path: _BoundPath, previous: bytes | None, expected_digest: str) -> None:
    """Rollback without ever unlinking or overwriting an unproven owner edit.

    The published name is first moved to a unique quarantine name. If its
    bytes are no longer ours, the same inode is linked back without clobbering
    anything that appeared concurrently. Quarantined generated bytes are
    intentionally retained: preserving a possible concurrent in-place edit is
    safer than aggressive cleanup during an already-failing transaction.
    """

    path.verify()
    quarantine_name = f".{path.name}.ari-rollback-preserved.{secrets.token_hex(12)}"
    try:
        os.rename(
            path.name,
            quarantine_name,
            src_dir_fd=path.directory.fd,
            dst_dir_fd=path.directory.fd,
        )
    except FileNotFoundError as exc:
        raise FinalizationError(f"published destination disappeared before rollback: {path.path}") from exc
    quarantine = path.child(quarantine_name)
    try:
        actual_digest = quarantine.digest()
    except BaseException:
        raise FinalizationError(
            f"rollback quarantined an unrecognized destination and preserved it at {quarantine.path}"
        )
    if actual_digest != expected_digest:
        try:
            os.link(
                quarantine.name,
                path.name,
                src_dir_fd=path.directory.fd,
                dst_dir_fd=path.directory.fd,
                follow_symlinks=False,
            )
        except FileExistsError as exc:
            raise FinalizationError(
                "concurrent owner edit was preserved in rollback quarantine because the destination "
                f"was also recreated: {quarantine.path}"
            ) from exc
        else:
            os.unlink(quarantine.name, dir_fd=path.directory.fd)
        raise FinalizationError(f"concurrent owner edit preserved; rollback refused to replace {path.path}")
    if previous is None:
        os.fsync(path.directory.fd)
        return
    staged = _stage_bytes(path, previous)
    try:
        try:
            os.link(
                staged.name,
                path.name,
                src_dir_fd=path.directory.fd,
                dst_dir_fd=path.directory.fd,
                follow_symlinks=False,
            )
        except FileExistsError as exc:
            raise FinalizationError(
                f"rollback refused to overwrite a concurrently recreated destination: {path.path}"
            ) from exc
        staged.unlink()
        os.fsync(path.directory.fd)
    finally:
        try:
            staged.unlink()
        except (FileNotFoundError, FinalizationError):
            pass


def _prepare_backup_directory(run_dir: Path, subject_root: Path) -> _BoundDirectory:
    """Create and bind the external run-owned backup directory without links."""

    backup_path = run_dir / "backups"
    try:
        backup_path.relative_to(subject_root)
    except ValueError:
        pass
    else:
        raise FinalizationError(
            f"persistent backup custody must remain outside the subject project: {backup_path}"
        )

    run_directory = _BoundDirectory(run_dir)
    try:
        run_directory.verify()
        created = False
        try:
            os.mkdir("backups", mode=0o700, dir_fd=run_directory.fd)
            created = True
        except FileExistsError:
            pass
        info = os.stat("backups", dir_fd=run_directory.fd, follow_symlinks=False)
        if not stat.S_ISDIR(info.st_mode):
            raise FinalizationError(
                f"run backup custody is not a physical directory: {backup_path}"
            )
        if created:
            os.fsync(run_directory.fd)
        bound = _BoundDirectory(backup_path)
        if bound.identities[-1] != (info.st_dev, info.st_ino):
            bound.close()
            raise FinalizationError(f"run backup directory changed while binding: {backup_path}")
        bound.verify()
        return bound
    except OSError as exc:
        raise FinalizationError(f"cannot prepare external backup custody {backup_path}: {exc}") from exc
    finally:
        run_directory.close()


def _backup_existing(
    path: _BoundPath,
    previous: bytes | None,
    timestamp: str,
    *,
    backup_directory: _BoundDirectory,
    kind: str,
) -> Path | None:
    if previous is None:
        return None
    if kind not in {"canon", "lock"}:
        raise FinalizationError(f"unsupported backup artifact kind: {kind!r}")
    path.verify()
    backup_directory.verify()
    stem = f"{kind}.{path.name}.ari-backup.{timestamp}"
    for suffix in range(1000):
        candidate = _BoundPath(
            backup_directory,
            stem if suffix == 0 else f"{stem}.{suffix}",
        )
        staged = _stage_bytes(candidate, previous)
        try:
            _publish_staged(staged, candidate, force=False)
            return candidate.path
        except FinalizationError:
            continue
        finally:
            try:
                staged.unlink()
            except (FileNotFoundError, FinalizationError):
                pass
    raise FinalizationError(
        f"cannot allocate a unique external backup path for {path.path} in {backup_directory.path}"
    )


def _artifact_digest(result: ValidationResult, name: str) -> str | None:
    value = result.coverage.get("artifacts", {}).get(name, {})
    digest = value.get("sha256") if isinstance(value, dict) else None
    return digest if isinstance(digest, str) else None


def _destination_unchanged(path: _BoundPath, previous: bytes | None) -> bool:
    if previous is None:
        return not path.exists()
    try:
        return path.digest() == _sha256_bytes(previous)
    except (OSError, FinalizationError):
        return False


def _frozen_publication_prior(
    scope: Mapping[str, Any],
    run: Mapping[str, Any],
    run_dir: Path,
    output: _BoundPath,
    *,
    force: bool,
) -> bytes | None:
    """Enforce the run-start output decision and prior-byte custody."""

    run_root = run_dir.resolve()
    publication = scope.get("publication")
    if not isinstance(publication, dict):
        raise FinalizationError("scope publication policy is missing")
    intended = publication.get("intended_output")
    if intended != str(output.path):
        raise FinalizationError(
            f"requested output does not match frozen intended_output: {output.path} != {intended!r}"
        )
    options = run.get("options")
    if not isinstance(options, dict) or options.get("intended_output") != intended:
        raise FinalizationError("run options do not bind the frozen intended output")
    replacement = publication.get("replacement")
    prior = publication.get("prior_bytes")
    if not isinstance(replacement, dict) or not isinstance(prior, dict):
        raise FinalizationError("scope publication replacement/prior_bytes policy is malformed")
    if replacement.get("authorization_class") != "output_replace":
        raise FinalizationError("scope publication replacement authorization class is invalid")
    if replacement.get("requires_force_confirmation") is not True:
        raise FinalizationError("scope publication replacement must require force confirmation")

    exists_now = output.exists()
    existed_at_freeze = replacement.get("existing_at_freeze")
    if not isinstance(existed_at_freeze, bool):
        raise FinalizationError("scope publication existing_at_freeze must be boolean")
    if existed_at_freeze != exists_now:
        raise FinalizationError("canon destination existence changed since run-start publication freeze")
    if not existed_at_freeze:
        if prior.get("status") != "ABSENT":
            raise FinalizationError("absent frozen output must carry ABSENT prior-byte status")
        return None

    if replacement.get("authorized") is not True:
        raise FinalizationError("frozen scope does not authorize output replacement")
    if not force:
        raise FinalizationError("existing frozen output requires explicit --force confirmation")
    if prior.get("status") != "CAPTURED_DECLARED_NAVIGATION":
        raise FinalizationError("existing frozen output lacks captured prior-byte custody")
    if prior.get("basis") != "DECLARED" or prior.get("canonical_support") is not False:
        raise FinalizationError("prior output must remain declared navigation, not canonical support")
    relative_value = prior.get("path")
    digest = prior.get("sha256")
    byte_count = prior.get("bytes")
    if not isinstance(relative_value, str) or not relative_value:
        raise FinalizationError("captured prior output path is missing")
    relative = PurePosixPath(relative_value)
    if relative.is_absolute() or any(part in {"", ".", ".."} for part in relative.parts):
        raise FinalizationError("captured prior output path is not a canonical run-relative path")
    if not isinstance(digest, str) or len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
        raise FinalizationError("captured prior output digest is invalid")
    if not isinstance(byte_count, int) or isinstance(byte_count, bool) or byte_count < 0:
        raise FinalizationError("captured prior output byte count is invalid")
    custody_path = run_root.joinpath(*relative.parts)
    try:
        custody_path.resolve(strict=True).relative_to(run_root)
        current = run_root
        for component in relative.parts:
            current = current / component
            if current.is_symlink():
                raise FinalizationError(
                    f"captured prior output custody must not traverse a symlink: {current}"
                )
        captured = custody_path.read_bytes()
    except (OSError, ValueError) as exc:
        raise FinalizationError(f"captured prior output is unavailable or escapes run custody: {exc}") from exc
    if len(captured) != byte_count or _sha256_bytes(captured) != digest:
        raise FinalizationError("captured prior output bytes do not match frozen size/digest")
    current = output.read_bytes()
    if _sha256_bytes(current) != digest or current != captured:
        raise FinalizationError("existing canon destination no longer matches captured prior bytes")
    return captured


def _subject_index(
    root: Path,
    scope: Mapping[str, Any],
    run_dir: Path,
    ignored_paths: Sequence[Path],
) -> dict[str, str]:
    include_paths = scope.get("include_paths", ["."])
    exclude_globs = scope.get("exclude_globs", [])
    if not isinstance(include_paths, list) or not all(isinstance(item, str) for item in include_paths):
        raise FinalizationError("scope include_paths are not a string array")
    if not isinstance(exclude_globs, list) or not all(isinstance(item, str) for item in exclude_globs):
        raise FinalizationError("scope exclude_globs are not a string array")
    ignored: set[str] = set()
    for path in ignored_paths:
        try:
            ignored.add(path.resolve(strict=False).relative_to(root).as_posix())
        except ValueError:
            continue
    try:
        inventory = scan_inventory(
            root,
            include_paths=include_paths,
            exclude_globs=exclude_globs,
            state_dir=run_dir,
            classify_vcs=False,
        )
    except (OSError, ValueError) as exc:
        raise FinalizationError(f"cannot capture publish-boundary subject custody: {exc}") from exc
    result: dict[str, str] = {}
    volatile = {"id", "mtime_ns", "bytes_hashed", "surface_roles", "vcs"}
    for item in inventory.get("items", []):
        if not isinstance(item, dict) or not isinstance(item.get("path"), str):
            continue
        path = str(item["path"])
        if path in ignored:
            continue
        stable = {key: value for key, value in item.items() if key not in volatile}
        result[f"item:{path}"] = _sha256_bytes(
            json.dumps(stable, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        )
    for kind in ("omissions", "issues"):
        for index, item in enumerate(inventory.get(kind, [])):
            if not isinstance(item, dict):
                continue
            path = str(item.get("path", ""))
            if path in ignored:
                continue
            key = str(item.get("id", f"{index}"))
            result[f"{kind}:{key}"] = _sha256_bytes(
                json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            )
    return result


def finalize_run(
    run_dir: os.PathLike[str] | str,
    *,
    draft: os.PathLike[str] | str | None = None,
    output: os.PathLike[str] | str | None = None,
    lock: os.PathLike[str] | str | None = None,
    project_root: os.PathLike[str] | str | None = None,
    force: bool = False,
    strict: bool = True,
) -> dict[str, Any]:
    """Validate and publish one canon.

    Existing final and lock files are never modified unless ``force`` is true.
    The draft is hashed by validation and again immediately before publication;
    a mutation at either boundary aborts without publishing the changed bytes.
    """

    directory = Path(run_dir).expanduser().resolve()
    draft_path = Path(draft).expanduser().resolve() if draft is not None else directory / "CANON.draft.md"
    frozen_output = _frozen_output_hint(directory)
    output_candidate = _destination_candidate_without_creation(
        output if output is not None else frozen_output
    )
    if str(output_candidate) != frozen_output:
        raise FinalizationError(
            "requested output does not match frozen intended_output: "
            f"{output_candidate} != {frozen_output!r}"
        )
    output_bound = _prepare_bound_path(frozen_output, create_parent=False)
    # Lock publication is also fail-closed with respect to parent creation:
    # the external run workspace (or an explicitly chosen parent) must exist.
    lock_bound = _prepare_bound_path(
        lock if lock is not None else directory / "canon.lock.json",
        create_parent=False,
    )
    output_path = output_bound.path
    lock_path = lock_bound.path

    if draft_path == output_path or output_path == lock_path or draft_path == lock_path:
        raise FinalizationError("draft, final canon, and lock paths must be distinct")
    try:
        protected_run_paths = {
            (directory / relative).resolve(strict=False)
            for relative in input_tree_index(directory)
        }
    except (OSError, ValueError) as exc:
        raise FinalizationError(f"cannot enumerate protected run inputs: {exc}") from exc
    for label, path in (("output", output_path), ("lock", lock_path)):
        if path in protected_run_paths:
            raise FinalizationError(f"{label} path overlaps a protected ARI input artifact: {path}")
    reserved_for_output = {
        (directory / "coverage.json").resolve(),
        (directory / "validation.json").resolve(),
        (directory / "canon.lock.json").resolve(),
    }
    reserved_for_lock = {
        (directory / "coverage.json").resolve(),
        (directory / "validation.json").resolve(),
        (directory / "CANON.md").resolve(),
    }
    if output_path in reserved_for_output:
        raise FinalizationError(f"output path overlaps reserved ARI state: {output_path}")
    if lock_path in reserved_for_lock:
        raise FinalizationError(f"lock path overlaps reserved ARI state: {lock_path}")
    if not force:
        occupied = [
            str(path.path)
            for path in (output_bound, lock_bound)
            if path.exists()
        ]
        if occupied:
            raise FinalizationError(
                "refusing to replace existing finalized artifact(s) without --force: " + ", ".join(occupied)
            )

    result = validate_run(
        directory,
        strict=strict,
        write_coverage=True,
        project_root=project_root,
    )
    # A validation callback may take arbitrarily long. Re-establish the exact
    # parent ancestry before any destination read, backup, or stage.
    output_bound.verify()
    lock_bound.verify()
    if not result.ok or result.status not in PUBLISHABLE_STATUSES:
        detail = "; ".join(result.errors[:5]) or "validation did not reach a publishable current state"
        raise FinalizationError(f"ARI validation failed closed with status {result.status}: {detail}")
    if draft_path != directory / "CANON.draft.md":
        # Validation is intentionally bound to the conventional draft.  A
        # caller may name it explicitly, but may not substitute an unvalidated
        # file through --draft.
        raise FinalizationError("--draft must resolve to the validated RUN_DIR/CANON.draft.md")
    try:
        draft_bytes = draft_path.read_bytes()
    except OSError as exc:
        raise FinalizationError(f"cannot read validated draft: {exc}") from exc
    draft_digest = _sha256_bytes(draft_bytes)
    validated_digest = _artifact_digest(result, "CANON.draft.md")
    if validated_digest is None or draft_digest != validated_digest:
        raise FinalizationError("CANON.draft.md changed during validation; refusing publication")

    coverage_path = directory / "coverage.json"
    validation_path = directory / "validation.json"
    try:
        coverage_digest = _sha256_file(coverage_path)
        validation_digest = _sha256_file(validation_path)
    except OSError as exc:
        raise FinalizationError(f"validated coverage/validation artifact is unavailable: {exc}") from exc
    run_digest = _artifact_digest(result, "run.json")
    snapshot_digest = _artifact_digest(result, "snapshot.json")
    try:
        run_document = json.loads((directory / "run.json").read_text(encoding="utf-8"))
        scope_document = json.loads((directory / "scope.json").read_text(encoding="utf-8"))
        snapshot_document = json.loads((directory / "snapshot.json").read_text(encoding="utf-8"))
        inventory_document = json.loads((directory / "inventory.json").read_text(encoding="utf-8"))
        sections_document = json.loads((directory / "sections.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise FinalizationError(f"validated metadata changed or became unreadable: {exc}") from exc
    frozen_prior_canon = _frozen_publication_prior(
        scope_document,
        run_document,
        directory,
        output_bound,
        force=force,
    )
    # A global --force may be needed for an old lock even when the canon was
    # absent at freeze. In that case canon publication remains atomic
    # create-if-absent and can never clobber a late owner-created file.
    canon_force = force and frozen_prior_canon is not None
    ledger_names = (
        "run.json",
        "scope.json",
        "snapshot.json",
        "inventory.json",
        "sections.json",
        "edges.jsonl",
        "claims.jsonl",
        "disagreements.jsonl",
    )
    ledger_hashes = {
        name: digest
        for name in ledger_names
        if (digest := _artifact_digest(result, name)) is not None
    }
    expected_input_digest = result.coverage.get("input_custody", {}).get("sha256")
    if not isinstance(expected_input_digest, str):
        raise FinalizationError("validator did not return an input custody digest")

    # Re-run all current-state gates immediately before preparing publication.
    # This second pass does not rewrite coverage/validation, so their exact
    # bytes remain part of the lock below.
    boundary_result = validate_run(
        directory,
        strict=strict,
        write_coverage=False,
        project_root=project_root,
    )
    if not boundary_result.ok or boundary_result.status not in PUBLISHABLE_STATUSES:
        detail = "; ".join(boundary_result.errors[:5]) or "publish-boundary validation failed"
        raise FinalizationError(
            f"ARI subject changed after validation; boundary status {boundary_result.status}: {detail}"
        )
    output_bound.verify()
    lock_bound.verify()
    boundary_input_digest = boundary_result.coverage.get("input_custody", {}).get("sha256")
    if boundary_input_digest != expected_input_digest:
        raise FinalizationError("ARI input custody changed between validation passes")
    if _sha256_file(coverage_path) != coverage_digest or _sha256_file(validation_path) != validation_digest:
        raise FinalizationError("coverage or validation findings changed after validation")

    project_root_value = result.coverage.get("project_root")
    if not isinstance(project_root_value, str):
        raise FinalizationError("validator did not return a project root")
    subject_root = Path(project_root_value).resolve()
    publication = scope_document.get("publication")
    if not isinstance(publication, dict):  # defensive; helper above already gates this
        raise FinalizationError("scope publication policy disappeared after validation")
    try:
        output_relative = output_path.relative_to(subject_root).as_posix()
    except ValueError:
        output_relative = None
    run_options = run_document.get("options")
    if not isinstance(run_options, dict):
        raise FinalizationError("run options disappeared after validation")
    if output_relative is None:
        if (
            publication.get("relation_to_canonical_root") != "external"
            or publication.get("derived_subject_path") is not None
            or publication.get("excluded_from_subject_inventory") is not False
            or run_options.get("derived_output_exclusion") is not None
        ):
            raise FinalizationError("external output relation/exclusion policy is inconsistent")
    else:
        exclude_globs = scope_document.get("exclude_globs")
        if (
            publication.get("relation_to_canonical_root") != "inside_canonical_root"
            or publication.get("derived_subject_path") != output_relative
            or publication.get("excluded_from_subject_inventory") is not True
            or run_options.get("derived_output_exclusion") != output_relative
            or not isinstance(exclude_globs, list)
            or output_relative not in exclude_globs
        ):
            raise FinalizationError("in-project output is not coherently frozen as a derived exclusion")
    try:
        lock_path.relative_to(subject_root)
    except ValueError:
        pass
    else:
        raise FinalizationError("canon lock must remain outside the subject project")
    represented_subject_paths: set[Path] = set()
    for item in inventory_document.get("items", []):
        if isinstance(item, dict) and isinstance(item.get("path"), str):
            represented_subject_paths.add((subject_root / str(item["path"])).resolve(strict=False))
    if output_path in represented_subject_paths:
        raise FinalizationError(
            "canon output overlaps a snapshot-represented project path; predeclare/exclude the derived output"
        )
    subject_ignored: list[Path] = [output_path, lock_path]
    subject_before = _subject_index(subject_root, scope_document, directory, subject_ignored)
    previous_lock = lock_bound.read_bytes() if force and lock_bound.exists() else None
    previous_canon = output_bound.read_bytes() if force and output_bound.exists() else None
    if previous_canon != frozen_prior_canon:
        raise FinalizationError("canon destination bytes diverged from frozen prior-byte custody")
    if force and not _destination_unchanged(output_bound, previous_canon):
        raise FinalizationError("canon destination changed before backup; refusing replacement")
    if force and not _destination_unchanged(lock_bound, previous_lock):
        raise FinalizationError("lock destination changed before backup; refusing replacement")
    backup_records: list[dict[str, str]] = []
    mutation_owned_inputs: list[Path] = []
    backup_directory: _BoundDirectory | None = None
    if force and (previous_canon is not None or previous_lock is not None):
        backup_directory = _prepare_backup_directory(directory, subject_root)
        backup_timestamp = _datetime.datetime.now(_datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        try:
            for kind, path, previous in (
                ("canon", output_bound, previous_canon),
                ("lock", lock_bound, previous_lock),
            ):
                backup = _backup_existing(
                    path,
                    previous,
                    backup_timestamp,
                    backup_directory=backup_directory,
                    kind=kind,
                )
                if backup is not None and previous is not None:
                    mutation_owned_inputs.append(backup)
                    backup_records.append(
                        {"kind": kind, "path": str(backup), "sha256": _sha256_bytes(previous)}
                    )
        finally:
            backup_directory.close()
    publication_exclusions: list[str] = []
    for path in subject_ignored:
        try:
            publication_exclusions.append(path.resolve(strict=False).relative_to(subject_root).as_posix())
        except ValueError:
            continue
    lock_document: dict[str, Any] = {
        "schema": LOCK_SCHEMA,
        "run_id": result.coverage.get("run_id"),
        "profile": result.coverage.get("profile"),
        "validation_status": result.status,
        "strict_citations": strict,
        "validator": {"version": VALIDATOR_VERSION, "coverage_schema": result.coverage.get("schema")},
        "validated_at": result.coverage.get("generated_at"),
        "finalized_at": _utc_now(),
        "draft": {"path": draft_path.name, "sha256": draft_digest},
        "canon": {"path": str(output_path), "sha256": draft_digest},
        "coverage": {"path": str(coverage_path), "sha256": coverage_digest},
        "validation": {"path": str(validation_path), "sha256": validation_digest},
        "evidence_index": result.coverage.get("evidence_index"),
        "ledgers": ledger_hashes,
        "run": {"path": str(directory / "run.json"), "sha256": run_digest},
        "snapshot": {
            "path": str(directory / "snapshot.json"),
            "sha256": snapshot_digest,
            "id": snapshot_document.get("snapshot_id", snapshot_document.get("id")),
        },
        "inventory": {
            "path": str(directory / "inventory.json"),
            "sha256": _artifact_digest(result, "inventory.json"),
            "id": inventory_document.get("inventory_id", inventory_document.get("id")),
        },
        "universe": {
            "id": sections_document.get("universe_id"),
            "revision": sections_document.get("universe_revision"),
        },
        "topology": run_document.get("topology"),
        "publication_boundary": {
            "project_root": str(subject_root),
            "subject_revalidated_before_publish": True,
            "derived_paths_excluded_from_post_publish_drift": sorted(set(publication_exclusions)),
        },
        "backups": backup_records,
    }
    lock_bytes = _canonical_json(lock_document)
    staged_lock = _stage_bytes(lock_bound, lock_bytes)
    staged_canon = _stage_bytes(output_bound, draft_bytes)
    subject_ignored.extend((Path(staged_lock), Path(staged_canon)))
    mutation_owned_inputs.extend((Path(staged_lock), Path(staged_canon)))

    def current_input_digest() -> str:
        return input_tree_digest(
            input_tree_index(directory, excluded_paths=mutation_owned_inputs)
        )

    lock_published = canon_published = False
    try:
        # Hash immediately before the first externally visible publication.
        # The staged canon contains the earlier bytes, so a changed draft can
        # never sneak into the output even if this check is attacked by a race.
        if _sha256_file(draft_path) != draft_digest:
            raise FinalizationError("CANON.draft.md changed after validation; refusing publication")
        if not isinstance(expected_input_digest, str) or current_input_digest() != expected_input_digest:
            raise FinalizationError("ARI input artifacts changed after validation; refusing publication")
        if _sha256_file(coverage_path) != coverage_digest or _sha256_file(validation_path) != validation_digest:
            raise FinalizationError("coverage or validation findings changed before publication")
        if _subject_index(subject_root, scope_document, directory, subject_ignored) != subject_before:
            raise FinalizationError("subject project changed before publication; refusing publication")
        output_bound.verify()
        lock_bound.verify()
        if force and not _destination_unchanged(output_bound, previous_canon):
            raise FinalizationError("canon destination changed after backup; refusing replacement")
        _publish_staged(staged_canon, output_bound, force=canon_force)
        canon_published = True
        if _sha256_file(draft_path) != draft_digest:
            raise FinalizationError("CANON.draft.md changed after canon publication; rolling back")
        if current_input_digest() != expected_input_digest:
            raise FinalizationError("ARI input artifacts changed during publication; rolling back")
        if _sha256_file(coverage_path) != coverage_digest or _sha256_file(validation_path) != validation_digest:
            raise FinalizationError("coverage or validation findings changed during publication; rolling back")
        if _subject_index(subject_root, scope_document, directory, subject_ignored) != subject_before:
            raise FinalizationError("subject project changed during publication; rolling back")
        output_bound.verify()
        lock_bound.verify()
        if force and not _destination_unchanged(lock_bound, previous_lock):
            raise FinalizationError("lock destination changed after backup; rolling back")
        _publish_staged(staged_lock, lock_bound, force=force)
        lock_published = True
        if output_bound.digest() != draft_digest or lock_bound.digest() != _sha256_bytes(lock_bytes):
            raise FinalizationError("post-publication hash verification failed; rolling back")
        if current_input_digest() != expected_input_digest:
            raise FinalizationError("ARI input artifacts changed during lock publication; rolling back")
        if _sha256_file(coverage_path) != coverage_digest or _sha256_file(validation_path) != validation_digest:
            raise FinalizationError("post-publication finding custody failed; rolling back")
        if _subject_index(subject_root, scope_document, directory, subject_ignored) != subject_before:
            raise FinalizationError("subject project changed before lock completion; rolling back")
    except BaseException as original:
        rollback_errors: list[str] = []
        if canon_published:
            try:
                _rollback_published(output_bound, previous_canon, draft_digest)
            except BaseException as exc:
                rollback_errors.append(f"canon: {exc}")
        if lock_published:
            try:
                _rollback_published(lock_bound, previous_lock, _sha256_bytes(lock_bytes))
            except BaseException as exc:
                rollback_errors.append(f"lock: {exc}")
        if rollback_errors:
            raise FinalizationError(
                f"publication failed ({original}); rollback preserved uncertain owner state: {rollback_errors}"
            ) from original
        raise
    finally:
        for staged in (staged_lock, staged_canon):
            try:
                staged.unlink()
            except (FileNotFoundError, FinalizationError):
                pass

    output_bound.directory.close()
    if lock_bound.directory is not output_bound.directory:
        lock_bound.directory.close()
    return lock_document


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validate and publish CANON.md with atomic per-file writes and an exact-hash lock."
    )
    parser.add_argument("run_dir", nargs="?", default=".", help="ARI run directory (default: current directory)")
    parser.add_argument("--run-dir", "--run", dest="run_dir_option", help="ARI run directory (named form)")
    parser.add_argument("--draft", help="validated draft path (must be RUN_DIR/CANON.draft.md)")
    parser.add_argument("--output", help="final canon path (default: frozen scope publication intended_output)")
    parser.add_argument("--lock", help="lock path (default: RUN_DIR/canon.lock.json)")
    parser.add_argument("--project-root", "--root", dest="project_root", help="override the snapshot project root")
    parser.add_argument("--force", action="store_true", help="replace existing final and lock artifacts with atomic per-file writes")
    parser.add_argument("--json", action="store_true", help="print the resulting canon lock")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        lock_document = finalize_run(
            args.run_dir_option or args.run_dir,
            draft=args.draft,
            output=args.output,
            lock=args.lock,
            project_root=args.project_root,
            force=args.force,
            strict=True,
        )
    except (FinalizationError, OSError, ValueError) as exc:
        print(f"ARI_FINALIZE BLOCKED: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(lock_document, indent=2, sort_keys=True, ensure_ascii=False))
    else:
        print(
            "ARI_FINALIZE published="
            f"{lock_document['canon']['path']} sha256={lock_document['canon']['sha256']} "
            f"status={lock_document['validation_status']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
