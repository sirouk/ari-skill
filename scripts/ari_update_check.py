#!/usr/bin/env python3
"""Install, inspect, update, and uninstall the portable ARI payload.

This module is intentionally Python-stdlib-only.  Copy installation is the
default.  Every mutation is preceded by manifest verification and staging in
the destination's parent; multi-target swaps roll back as one transaction.
"""

from __future__ import annotations

import argparse
import ast
import contextlib
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Iterator, Mapping, NoReturn, Sequence

try:
    import fcntl
except ImportError:  # pragma: no cover - native Windows is rejected in main.
    fcntl = None  # type: ignore[assignment]


MANIFEST_SCHEMA = "ari.payload-manifest.v1"
INSTALL_SCHEMA = "ari.install.v1"
STAGE_SCHEMA = "ari.install-stage.v1"
STATUS_RECEIPT_SCHEMA = "ari.update-preflight.v1"
DEFAULT_SOURCE = "https://github.com/sirouk/ari-skill.git"
DEFAULT_REF = "main"
MANIFEST_NAME = "payload.manifest.json"
METADATA_NAME = ".ari-install.json"
STAGE_MARKER = ".ari-stage-owner.json"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-fA-F]{40}$")
GITHUB_RE = re.compile(r"^(?:https://github\.com/|git@github\.com:)([^/]+/[^/]+?)(?:\.git)?$")
REQUIRED_PAYLOAD = frozenset(
    {
        "LICENSE.txt",
        "SKILL.md",
        "agents/openai.yaml",
        "assets/CANON.template.md",
        "assets/PACKET.template.md",
        "assets/REPORT.template.md",
        "install.sh",
        "references/CANON_CONTRACT.md",
        "references/EVIDENCE.md",
        "references/PORTABILITY.md",
        "references/PROTOCOL.md",
        "scripts/ari_derived.py",
        "scripts/ari_doctor.py",
        "scripts/ari_finalize.py",
        "scripts/ari_inventory.py",
        "scripts/ari_run.py",
        "scripts/ari_update_check.py",
        "scripts/ari_validate.py",
    }
)
TARGET_ALIASES = {
    "shared": "shared",
    "codex": "shared",
    "gemini": "shared",
    "opencode": "shared",
    "cursor": "shared",
    "copilot": "shared",
    "claude": "claude",
    "hermes": "hermes",
}


class AriInstallError(RuntimeError):
    """A fail-closed installer or integrity error."""


@dataclass(frozen=True)
class Manifest:
    raw: bytes
    digest: str
    files: dict[str, str]


@dataclass(frozen=True)
class Payload:
    root: Path
    manifest: Manifest
    source: str
    source_kind: str
    ref: str
    commit: str
    commit_kind: str
    dirty_source: bool | None
    dirty_source_state: str


@dataclass(frozen=True)
class Destination:
    path: Path
    target: str
    aliases: tuple[str, ...]
    expected_root: Path | None
    explicit: bool


@dataclass
class InstallState:
    destination: Destination
    kind: str
    metadata: dict[str, Any] | None = None
    missing: tuple[str, ...] = ()
    changed: tuple[str, ...] = ()
    extra: tuple[str, ...] = ()
    reason: str = ""

    @property
    def locally_changed(self) -> bool:
        return bool(self.missing or self.changed or self.extra)


@dataclass
class StagedTarget:
    destination: Destination
    stage: Path
    state: InstallState
    parent_guard: "_DirectoryGuard | None" = None
    destination_custody: str | None = None
    stage_name: str | None = None


def _directory_flags() -> int:
    return (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )


def _open_physical_directory(path: Path) -> tuple[int, tuple[tuple[int, int], ...]]:
    if not path.is_absolute():
        raise AriInstallError(f"destination parent is not absolute: {path}")
    descriptor = os.open(path.anchor, _directory_flags())
    identities: list[tuple[int, int]] = []
    try:
        info = os.fstat(descriptor)
        identities.append((info.st_dev, info.st_ino))
        for component in path.parts[1:]:
            next_descriptor = os.open(component, _directory_flags(), dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_descriptor
            info = os.fstat(descriptor)
            identities.append((info.st_dev, info.st_ino))
        return descriptor, tuple(identities)
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise


class _DirectoryGuard:
    """Stable parent descriptor with a physical, no-follow ancestry seal."""

    def __init__(self, path: Path) -> None:
        self.fd = -1
        try:
            self.path = path.resolve(strict=True)
            self.fd, self.identities = _open_physical_directory(self.path)
        except OSError as exc:
            raise AriInstallError(f"cannot bind destination parent {path}: {exc}") from exc

    def verify(self) -> None:
        try:
            held = os.fstat(self.fd)
            descriptor, identities = _open_physical_directory(self.path)
        except OSError as exc:
            raise AriInstallError(
                f"destination parent ancestry changed or became unsafe: {self.path}: {exc}"
            ) from exc
        try:
            if identities != self.identities or (held.st_dev, held.st_ino) != self.identities[-1]:
                raise AriInstallError(f"destination parent identity changed: {self.path}")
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


def _rmtree_at(parent_fd: int, name: str) -> None:
    """Recursively remove one physical child without following links."""

    flags = _directory_flags()
    try:
        descriptor = os.open(name, flags, dir_fd=parent_fd)
    except NotADirectoryError:
        os.unlink(name, dir_fd=parent_fd)
        return
    try:
        with os.scandir(descriptor) as entries:
            for entry in entries:
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode):
                    _rmtree_at(descriptor, entry.name)
                else:
                    os.unlink(entry.name, dir_fd=descriptor)
    finally:
        os.close(descriptor)
    os.rmdir(name, dir_fd=parent_fd)


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_regular_nofollow(path: Path, label: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise AriInstallError(f"cannot safely open {label}: {path}: {exc}") from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise AriInstallError(f"{label} is not a physical regular file: {path}")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    try:
        named = os.stat(path, follow_symlinks=False)
    except OSError as exc:
        raise AriInstallError(f"{label} changed while reading: {path}: {exc}") from exc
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
        named.st_dev,
        named.st_ino,
        named.st_size,
        named.st_mtime_ns,
        named.st_ctime_ns,
    )
    if (
        before_identity != after_identity
        or before_identity != named_identity
        or not stat.S_ISREG(named.st_mode)
    ):
        raise AriInstallError(f"{label} changed while reading: {path}")
    return b"".join(chunks)


def _read_regular_at(
    parent_fd: int,
    name: str,
    label: str,
    *,
    max_bytes: int | None = None,
) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(name, flags, dir_fd=parent_fd)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise AriInstallError(f"{label} is not a physical regular file")
        if max_bytes is not None and before.st_size > max_bytes:
            raise AriInstallError(f"{label} exceeds the {max_bytes}-byte import limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise AriInstallError(f"{label} exceeds the {max_bytes}-byte import limit")
            chunks.append(chunk)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    identity = lambda item: (
        item.st_dev,
        item.st_ino,
        item.st_size,
        item.st_mtime_ns,
        item.st_ctime_ns,
    )
    if (
        identity(before) != identity(after)
        or identity(before) != identity(named)
        or not stat.S_ISREG(named.st_mode)
    ):
        raise AriInstallError(f"{label} changed while reading")
    return b"".join(chunks)


def _canonical_json(value: Mapping[str, Any]) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def _pairs_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise AriInstallError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _strict_json(data: bytes, label: str) -> dict[str, Any]:
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_pairs_without_duplicates)
    except (UnicodeError, json.JSONDecodeError, AriInstallError) as exc:
        raise AriInstallError(f"malformed {label}: {exc}") from exc
    if not isinstance(value, dict):
        raise AriInstallError(f"malformed {label}: top level must be an object")
    return value


def _validate_relative_path(value: object) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise AriInstallError(f"invalid payload path: {value!r}")
    if "\\" in value or "\x00" in value or "//" in value:
        raise AriInstallError(f"non-canonical payload path: {value!r}")
    pure = PurePosixPath(value)
    if pure.is_absolute() or any(part in {"", ".", ".."} for part in pure.parts):
        raise AriInstallError(f"unsafe payload path: {value!r}")
    if pure.as_posix() != value:
        raise AriInstallError(f"non-canonical payload path: {value!r}")
    return value


def parse_manifest(data: bytes) -> Manifest:
    document = _strict_json(data, MANIFEST_NAME)
    if set(document) != {"schema", "algorithm", "files"}:
        unknown = sorted(set(document) - {"schema", "algorithm", "files"})
        missing = sorted({"schema", "algorithm", "files"} - set(document))
        raise AriInstallError(f"manifest fields mismatch; missing={missing} unknown={unknown}")
    if document.get("schema") != MANIFEST_SCHEMA or document.get("algorithm") != "sha256":
        raise AriInstallError("unsupported payload manifest schema or digest algorithm")
    raw_files = document.get("files")
    if not isinstance(raw_files, dict) or not raw_files:
        raise AriInstallError("manifest files must be a non-empty object")
    files: dict[str, str] = {}
    for raw_path, raw_digest in raw_files.items():
        path = _validate_relative_path(raw_path)
        if not isinstance(raw_digest, str) or not SHA256_RE.fullmatch(raw_digest):
            raise AriInstallError(f"invalid lowercase SHA-256 for payload path {path!r}")
        files[path] = raw_digest
    missing_required = sorted(REQUIRED_PAYLOAD - set(files))
    if missing_required:
        raise AriInstallError(f"manifest omits required ARI payload files: {missing_required}")
    if sum(1 for path in files if PurePosixPath(path).name == "SKILL.md") != 1:
        raise AriInstallError("manifest must contain exactly one SKILL.md")
    return Manifest(raw=data, digest=_sha256_bytes(data), files=dict(sorted(files.items())))


def _safe_payload_path(root: Path, relative: str) -> Path:
    path = root.joinpath(*relative.split("/"))
    cursor = root
    for part in relative.split("/"):
        cursor = cursor / part
        if cursor.is_symlink():
            raise AriInstallError(f"payload path is a symlink: {relative}")
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(root.resolve(strict=True))
    except (OSError, ValueError) as exc:
        raise AriInstallError(f"payload path escapes source root: {relative}") from exc
    try:
        mode = path.lstat().st_mode
    except OSError as exc:
        raise AriInstallError(f"cannot stat payload path {relative}: {exc}") from exc
    if not stat.S_ISREG(mode):
        raise AriInstallError(f"payload path is not a regular file: {relative}")
    return path


def _verify_payload_tree(root: Path, manifest: Manifest) -> None:
    for relative, expected in manifest.files.items():
        path = _safe_payload_path(root, relative)
        actual = _sha256_file(path)
        if actual != expected:
            raise AriInstallError(
                f"payload digest mismatch for {relative}: expected {expected}, got {actual}"
            )


def _download(url: str, *, maximum: int = 32 * 1024 * 1024) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "ari-installer/1"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            data = response.read(maximum + 1)
    except Exception as exc:
        raise AriInstallError(f"download failed for {url}: {exc}") from exc
    if len(data) > maximum:
        raise AriInstallError(f"download exceeds {maximum} bytes: {url}")
    return data


def _github_repo(source: str) -> str:
    match = GITHUB_RE.fullmatch(source)
    if not match:
        raise AriInstallError(f"remote source is not a supported GitHub repository URL: {source}")
    return match.group(1)


def _remote_manifest_at_commit(source: str, commit: str) -> Manifest:
    """Fetch and validate the payload manifest at one immutable Git commit."""

    if not COMMIT_RE.fullmatch(commit):
        raise AriInstallError(f"remote status resolved a non-commit value: {commit!r}")
    repo = _github_repo(source)
    raw = f"https://raw.githubusercontent.com/{repo}/{commit.lower()}"
    return parse_manifest(_download(f"{raw}/{MANIFEST_NAME}"))


def _ls_remote_commit(output: str, ref: str) -> str | None:
    """Select the commit SHA for *ref*, preferring a peeled annotated tag."""

    records: dict[str, str] = {}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) >= 2 and COMMIT_RE.fullmatch(fields[0]):
            records[fields[1]] = fields[0].lower()
    if not records:
        return None

    peeled_name = f"{ref}^{{}}" if ref.startswith("refs/") else f"refs/tags/{ref}^{{}}"
    if peeled_name in records:
        return records[peeled_name]
    peeled = {sha for name, sha in records.items() if name.endswith("^{}")}
    if len(peeled) == 1:
        return peeled.pop()

    preferred = [ref] if ref.startswith("refs/") else [f"refs/heads/{ref}", f"refs/tags/{ref}", ref]
    for name in preferred:
        if name in records:
            return records[name]
    candidates = set(records.values())
    return candidates.pop() if len(candidates) == 1 else None


def _resolve_remote_commit(source: str, ref: str, explicit: str | None) -> str:
    candidate = explicit or (ref if COMMIT_RE.fullmatch(ref) else "")
    if candidate:
        if not COMMIT_RE.fullmatch(candidate):
            raise AriInstallError("--commit/ARI_COMMIT must be a full 40-hex commit")
        return candidate.lower()
    try:
        result = subprocess.run(
            ["git", "ls-remote", source, ref, f"{ref}^{{}}"],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        resolved = _ls_remote_commit(result.stdout, ref)
        if resolved is not None:
            return resolved
    except (OSError, subprocess.SubprocessError):
        pass
    repo = _github_repo(source)
    url = f"https://api.github.com/repos/{repo}/commits/{urllib.parse.quote(ref, safe='')}"
    document = _strict_json(_download(url), "GitHub commit response")
    commit = document.get("sha")
    if not isinstance(commit, str) or not COMMIT_RE.fullmatch(commit):
        raise AriInstallError(f"ref {ref!r} did not resolve to a full 40-hex commit")
    return commit.lower()


def _local_git_state(root: Path) -> tuple[str | None, bool | None]:
    try:
        commit_result = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
        commit = commit_result.stdout.strip().lower()
        if commit_result.returncode != 0 or not COMMIT_RE.fullmatch(commit):
            return None, None
        dirty_result = subprocess.run(
            ["git", "-C", str(root), "status", "--porcelain", "--untracked-files=normal"],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
        dirty = None if dirty_result.returncode != 0 else bool(dirty_result.stdout)
        return commit, dirty
    except (OSError, subprocess.SubprocessError):
        return None, None


def _local_source_path(source: str) -> Path | None:
    if source.startswith("file://"):
        parsed = urllib.parse.urlparse(source)
        if parsed.netloc not in {"", "localhost"}:
            raise AriInstallError("file:// source must be local")
        return Path(urllib.parse.unquote(parsed.path)).expanduser()
    if "://" in source or source.startswith("git@"):
        return None
    return Path(source).expanduser()


def acquire_payload(
    source: str,
    ref: str,
    commit_option: str | None,
    scratch: Path,
) -> Payload:
    local = _local_source_path(source)
    if local is not None:
        if local.is_symlink():
            raise AriInstallError(f"local source root must not be a symlink: {local}")
        try:
            root = local.resolve(strict=True)
        except OSError as exc:
            raise AriInstallError(f"local source is unavailable: {local}: {exc}") from exc
        if not root.is_dir():
            raise AriInstallError(f"local source is not a directory: {root}")
        try:
            manifest_bytes = _read_regular_nofollow(
                root / MANIFEST_NAME,
                "local source payload manifest",
            )
        except OSError as exc:
            raise AriInstallError(f"cannot read local {MANIFEST_NAME}: {exc}") from exc
        manifest = parse_manifest(manifest_bytes)
        _verify_payload_tree(root, manifest)
        git_commit, dirty = _local_git_state(root)
        if commit_option and (not COMMIT_RE.fullmatch(commit_option) or (git_commit and git_commit != commit_option.lower())):
            raise AriInstallError("explicit commit does not match local checkout HEAD")
        commit = git_commit or _sha256_bytes(manifest.raw)[:40]
        return Payload(
            root=root,
            manifest=manifest,
            source=str(root),
            source_kind="local",
            ref=ref,
            commit=commit,
            commit_kind="git" if git_commit else "manifest-derived-local-snapshot",
            dirty_source=dirty,
            dirty_source_state="dirty" if dirty else ("clean" if dirty is False else "unknown"),
        )

    commit = _resolve_remote_commit(source, ref, commit_option)
    repo = _github_repo(source)
    raw = f"https://raw.githubusercontent.com/{repo}/{commit}"
    root = scratch / "remote-payload"
    root.mkdir(mode=0o700)
    manifest_bytes = _download(f"{raw}/{MANIFEST_NAME}")
    manifest = parse_manifest(manifest_bytes)
    for relative, expected in manifest.files.items():
        data = _download(f"{raw}/{urllib.parse.quote(relative, safe='/')}")
        actual = _sha256_bytes(data)
        if actual != expected:
            raise AriInstallError(
                f"payload digest mismatch for {relative}: expected {expected}, got {actual}"
            )
        path = root.joinpath(*relative.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_bytes(data)
        os.chmod(path, 0o600)
    (root / MANIFEST_NAME).write_bytes(manifest.raw)
    os.chmod(root / MANIFEST_NAME, 0o600)
    _verify_payload_tree(root, manifest)
    return Payload(
        root=root,
        manifest=manifest,
        source=source,
        source_kind="remote",
        ref=ref,
        commit=commit,
        commit_kind="git",
        dirty_source=False,
        dirty_source_state="clean",
    )


def _absolute(path: Path) -> Path:
    # Canonical physical spelling prevents /tmp vs /private/tmp (and similar
    # parent-symlink aliases) from invalidating exact ownership proof later.
    return Path(os.path.abspath(os.path.expanduser(str(path)))).resolve(strict=False)


def _destination_path(path: Path) -> Path:
    """Canonicalize ancestors while preserving the final component as a link."""

    expanded = Path(os.path.abspath(os.path.expanduser(str(path))))
    return expanded.parent.resolve(strict=False) / expanded.name


def _env_path(name: str, fallback: Path) -> Path:
    value = os.environ.get(name)
    return Path(value) if value else fallback


def _home() -> Path:
    configured = os.environ.get("HOME")
    if configured:
        return _absolute(Path(configured))
    try:
        import pwd

        discovered = pwd.getpwuid(os.getuid()).pw_dir
    except (ImportError, KeyError, OSError) as exc:
        raise AriInstallError("HOME is unset or empty and the user home cannot be discovered") from exc
    if not discovered:
        raise AriInstallError("HOME is unset or empty and the user home cannot be discovered")
    return _absolute(Path(discovered))


def _known_executable(home: Path, names: Sequence[str]) -> bool:
    directories = (
        home / ".local" / "bin",
        home / "bin",
        Path("/usr/local/bin"),
        Path("/opt/homebrew/bin"),
    )
    if any((directory / name).is_file() for directory in directories for name in names):
        return True
    return any(shutil.which(name) for name in names)


def _auto_targets(home: Path) -> list[str]:
    agents_home = _absolute(_env_path("AGENTS_HOME", home / ".agents"))
    claude_home = _absolute(_env_path("CLAUDE_CONFIG_DIR", home / ".claude"))
    hermes_home = _absolute(_env_path("HERMES_HOME", home / ".hermes"))
    selected: list[str] = []
    if agents_home.exists() or _known_executable(
        home, ("codex", "gemini", "opencode", "cursor", "github-copilot", "copilot")
    ):
        selected.append("shared")
    if claude_home.exists() or _known_executable(home, ("claude",)):
        selected.append("claude")
    if hermes_home.exists() or _known_executable(home, ("hermes",)):
        selected.append("hermes")
    return selected or ["shared"]


def _parse_targets(value: str | None, home: Path) -> list[tuple[str, tuple[str, ...]]]:
    raw = value or "auto"
    tokens = [token.strip().lower() for token in raw.split(",") if token.strip()]
    if not tokens:
        raise AriInstallError("--targets must not be empty")
    if "auto" in tokens:
        if len(tokens) != 1:
            raise AriInstallError("auto cannot be combined with explicit targets")
        tokens = _auto_targets(home)
    elif "all" in tokens:
        if len(tokens) != 1:
            raise AriInstallError("all cannot be combined with explicit targets")
        tokens = ["shared", "claude", "hermes"]
    unknown = sorted(set(tokens) - set(TARGET_ALIASES))
    if unknown:
        raise AriInstallError(f"unknown target(s): {unknown}")
    aliases_by_physical: dict[str, list[str]] = {}
    order: list[str] = []
    for token in tokens:
        physical = TARGET_ALIASES[token]
        if physical not in aliases_by_physical:
            aliases_by_physical[physical] = []
            order.append(physical)
        if token not in aliases_by_physical[physical]:
            aliases_by_physical[physical].append(token)
    return [(physical, tuple(aliases_by_physical[physical])) for physical in order]


def _reject_dangerous_destination(path: Path, home: Path) -> None:
    if path in {Path(path.anchor), home, home.parent}:
        raise AriInstallError(f"refusing dangerous destination: {path}")


def resolve_destinations(
    *,
    targets: str | None,
    scope: str,
    project: str | None,
    destination: str | None,
    self_skill_dir: Path | None,
    command: str,
) -> list[Destination]:
    home = _home()
    if destination:
        path = _destination_path(Path(destination))
        _reject_dangerous_destination(path, home)
        return [Destination(path=path, target="explicit", aliases=("explicit",), expected_root=None, explicit=True)]
    if targets is None and command in {"status", "update", "uninstall"} and self_skill_dir is not None:
        path = _destination_path(self_skill_dir)
        _reject_dangerous_destination(path, home)
        return [Destination(path=path, target="installed", aliases=("installed",), expected_root=None, explicit=True)]

    parsed = _parse_targets(targets, home)
    agents_home = _absolute(_env_path("AGENTS_HOME", home / ".agents"))
    claude_home = _absolute(_env_path("CLAUDE_CONFIG_DIR", home / ".claude"))
    hermes_home = _absolute(_env_path("HERMES_HOME", home / ".hermes"))
    if scope == "project":
        project_root = _absolute(Path(project or os.getcwd()))
        if not project_root.is_dir():
            raise AriInstallError(f"project root is not an existing directory: {project_root}")
    else:
        project_root = None

    destinations: list[Destination] = []
    seen: dict[Path, Destination] = {}
    for target, aliases in parsed:
        if scope == "user":
            if target == "shared":
                expected_root = agents_home / "skills"
            elif target == "claude":
                expected_root = claude_home / "skills"
            else:
                expected_root = hermes_home / "skills" / "software-development"
        else:
            assert project_root is not None
            if target == "shared":
                expected_root = project_root / ".agents" / "skills"
            elif target == "claude":
                expected_root = project_root / ".claude" / "skills"
            else:
                raise AriInstallError(
                    "Hermes has no universal project-scope skill location; choose an explicit --dest"
                )
        path = _destination_path(expected_root / "ari")
        _reject_dangerous_destination(path, home)
        item = Destination(
            path=path,
            target=target,
            aliases=aliases,
            expected_root=_absolute(expected_root),
            explicit=False,
        )
        prior = seen.get(path)
        if prior is None:
            seen[path] = item
            destinations.append(item)
        else:
            merged = tuple(dict.fromkeys((*prior.aliases, *aliases)))
            replacement = Destination(
                path=prior.path,
                target=prior.target,
                aliases=merged,
                expected_root=prior.expected_root,
                explicit=prior.explicit,
            )
            destinations[destinations.index(prior)] = replacement
            seen[path] = replacement
    return destinations


def _walk_payload_entries(root: Path) -> tuple[set[str], set[str]]:
    files: set[str] = set()
    symlinks: set[str] = set()
    for current, directories, names in os.walk(root, topdown=True, followlinks=False):
        base = Path(current)
        retained: list[str] = []
        for name in directories:
            path = base / name
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                symlinks.add(relative)
                files.add(relative)
            else:
                retained.append(name)
        directories[:] = retained
        for name in names:
            path = base / name
            relative = path.relative_to(root).as_posix()
            files.add(relative)
            if path.is_symlink():
                symlinks.add(relative)
    return files, symlinks


def _load_install_metadata(path: Path, destination: Destination) -> tuple[dict[str, Any] | None, str]:
    try:
        data = _read_regular_nofollow(path, "ownership metadata control file")
        document = _strict_json(data, METADATA_NAME)
    except (OSError, AriInstallError) as exc:
        return None, str(exc)
    if document.get("schema") != INSTALL_SCHEMA or document.get("skill") != "ari":
        return None, "ownership metadata schema/skill mismatch"
    recorded_destination = document.get("destination")
    if not isinstance(recorded_destination, str) or _destination_path(Path(recorded_destination)) != destination.path:
        return None, "ownership metadata destination mismatch"
    files = document.get("files")
    if not isinstance(files, dict) or any(
        not isinstance(path, str) or not isinstance(digest, str) or not SHA256_RE.fullmatch(digest)
        for path, digest in files.items()
    ):
        return None, "ownership metadata files map is malformed"
    return document, ""


def inspect_destination(destination: Destination) -> InstallState:
    path = destination.path
    if not path.exists() and not path.is_symlink():
        return InstallState(destination=destination, kind="absent", reason="destination does not exist")
    if path.is_symlink() or not path.is_dir():
        return InstallState(destination=destination, kind="unmanaged", reason="destination is not a physical directory")
    metadata_path = path / METADATA_NAME
    if metadata_path.is_symlink():
        return InstallState(
            destination=destination,
            kind="unmanaged",
            reason="ownership metadata control file is a symlink",
        )
    metadata, reason = _load_install_metadata(metadata_path, destination)
    if metadata is None:
        return InstallState(destination=destination, kind="unmanaged", reason=reason)
    manifest_path = path / MANIFEST_NAME
    if manifest_path.is_symlink():
        return InstallState(
            destination=destination,
            kind="managed",
            metadata=metadata,
            changed=(MANIFEST_NAME,),
            reason="payload manifest control file is a symlink",
        )
    try:
        manifest_bytes = _read_regular_nofollow(manifest_path, "payload manifest control file")
        manifest = parse_manifest(manifest_bytes)
    except (OSError, AriInstallError) as exc:
        return InstallState(
            destination=destination,
            kind="managed",
            metadata=metadata,
            changed=(MANIFEST_NAME,),
            reason=str(exc),
        )

    missing: set[str] = set()
    changed: set[str] = set()
    expected_files = metadata.get("files", {})
    if expected_files != manifest.files:
        changed.add(METADATA_NAME)
    if metadata.get("payload_manifest_sha256") != manifest.digest:
        changed.add(MANIFEST_NAME)
    actual_entries, symlinks = _walk_payload_entries(path)
    allowed_entries = set(manifest.files) | {MANIFEST_NAME, METADATA_NAME}
    extra = actual_entries - allowed_entries
    for relative, expected in manifest.files.items():
        candidate = path.joinpath(*relative.split("/"))
        if not candidate.exists() and not candidate.is_symlink():
            missing.add(relative)
            continue
        if relative in symlinks:
            changed.add(relative)
            continue
        try:
            if not candidate.is_file() or _sha256_file(candidate) != expected:
                changed.add(relative)
        except OSError:
            changed.add(relative)
    return InstallState(
        destination=destination,
        kind="managed",
        metadata=metadata,
        missing=tuple(sorted(missing)),
        changed=tuple(sorted(changed)),
        extra=tuple(sorted(extra)),
        reason=reason,
    )


def _destination_custody_once(path: Path) -> str:
    """Hash the exact destination tree without following symbolic links."""

    try:
        root_info = path.lstat()
    except FileNotFoundError:
        return _sha256_bytes(b"ABSENT")
    records: list[dict[str, Any]] = []
    if stat.S_ISLNK(root_info.st_mode):
        records.append({"path": ".", "kind": "symlink", "target": os.readlink(path)})
    elif not stat.S_ISDIR(root_info.st_mode):
        if stat.S_ISREG(root_info.st_mode):
            records.append({"path": ".", "kind": "file", "sha256": _sha256_file(path)})
        else:
            records.append({"path": ".", "kind": "special", "mode": stat.S_IFMT(root_info.st_mode)})
    else:
        records.append({"path": ".", "kind": "directory", "mode": stat.S_IMODE(root_info.st_mode)})
        for current, directories, names in os.walk(path, topdown=True, followlinks=False):
            base = Path(current)
            retained: list[str] = []
            for name in sorted(directories):
                candidate = base / name
                relative = candidate.relative_to(path).as_posix()
                info = candidate.lstat()
                if stat.S_ISLNK(info.st_mode):
                    records.append({"path": relative, "kind": "symlink", "target": os.readlink(candidate)})
                else:
                    records.append(
                        {"path": relative, "kind": "directory", "mode": stat.S_IMODE(info.st_mode)}
                    )
                    retained.append(name)
            directories[:] = retained
            for name in sorted(names):
                candidate = base / name
                relative = candidate.relative_to(path).as_posix()
                before = candidate.lstat()
                if stat.S_ISLNK(before.st_mode):
                    records.append({"path": relative, "kind": "symlink", "target": os.readlink(candidate)})
                elif stat.S_ISREG(before.st_mode):
                    digest = _sha256_file(candidate)
                    after = candidate.lstat()
                    before_identity = (
                        before.st_dev,
                        before.st_ino,
                        before.st_size,
                        before.st_mtime_ns,
                    )
                    after_identity = (
                        after.st_dev,
                        after.st_ino,
                        after.st_size,
                        after.st_mtime_ns,
                    )
                    if before_identity != after_identity:
                        raise AriInstallError(f"destination changed while hashing: {candidate}")
                    records.append(
                        {
                            "path": relative,
                            "kind": "file",
                            "mode": stat.S_IMODE(before.st_mode),
                            "sha256": digest,
                        }
                    )
                else:
                    records.append(
                        {"path": relative, "kind": "special", "mode": stat.S_IFMT(before.st_mode)}
                    )
    return _sha256_bytes(
        json.dumps(records, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    )


def _destination_custody(path: Path, guard: _DirectoryGuard | None = None) -> str:
    if guard is not None:
        guard.verify()
    first = _destination_custody_once(path)
    second = _destination_custody_once(path)
    if first != second:
        raise AriInstallError(f"destination changed while sealing transaction custody: {path}")
    if guard is not None:
        guard.verify()
    return first


def _quoted(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _changes_text(state: InstallState) -> str:
    return (
        f"missing={_quoted(list(state.missing))} "
        f"changed={_quoted(list(state.changed))} extra={_quoted(list(state.extra))}"
    )


def _hermes_shared_configured() -> bool:
    home = _home()
    agents_skills = str(_absolute(_env_path("AGENTS_HOME", home / ".agents")) / "skills")
    hermes_home = _absolute(_env_path("HERMES_HOME", home / ".hermes"))
    candidates = (
        hermes_home / "config.yaml",
        hermes_home / "config.yml",
        hermes_home / "config.json",
        hermes_home / "settings.yaml",
        hermes_home / "settings.json",
    )
    needles = {agents_skills, "~/.agents/skills", "$HOME/.agents/skills", ".agents/skills"}
    for candidate in candidates:
        try:
            if candidate.stat().st_size > 1024 * 1024:
                continue
            text = candidate.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if any(needle in text for needle in needles):
            return True
    return False


def _warn_hermes_duplicate(destinations: Sequence[Destination]) -> None:
    targets = {destination.target for destination in destinations}
    if "hermes" in targets and _hermes_shared_configured():
        print(
            "WARNING HERMES_DUPLICATE: Hermes may scan the shared ARI and its local higher-precedence "
            "copy; keep both synchronized or choose one physical target.",
            file=sys.stderr,
        )


def _warn_duplicate_coherence(destinations: Sequence[Destination]) -> None:
    """Expose physically distinct ARI copies and divergent payload receipts."""

    candidates: dict[Path, Destination] = {item.path: item for item in destinations}
    try:
        home = _home()
        known = (
            ("shared", _absolute(_env_path("AGENTS_HOME", home / ".agents")) / "skills" / "ari"),
            ("claude", _absolute(_env_path("CLAUDE_CONFIG_DIR", home / ".claude")) / "skills" / "ari"),
            (
                "hermes",
                _absolute(_env_path("HERMES_HOME", home / ".hermes"))
                / "skills"
                / "software-development"
                / "ari",
            ),
        )
        for target, raw_path in known:
            path = _destination_path(raw_path)
            candidates.setdefault(
                path,
                Destination(path=path, target=target, aliases=(target,), expected_root=None, explicit=False),
            )
    except (AriInstallError, OSError):
        pass

    selected_paths = {item.path for item in destinations}
    if len(selected_paths) > 1:
        print(
            "WARNING MULTIPLE_INSTALL_TARGETS: physically distinct ARI copies may be visible to the same host; "
            f"destinations={_quoted(sorted(str(path) for path in selected_paths))}",
            file=sys.stderr,
        )

    managed: list[tuple[Path, str | None]] = []
    for path, destination in candidates.items():
        state = inspect_destination(destination)
        if state.kind != "managed" or state.metadata is None:
            continue
        digest = state.metadata.get("payload_manifest_sha256")
        managed.append((path, digest if isinstance(digest, str) else None))
    if len(managed) < 2:
        return
    detail = [{"path": str(path), "manifest": digest} for path, digest in sorted(managed, key=lambda item: str(item[0]))]
    print(
        "WARNING DUPLICATE_ARI_COPIES: multiple managed physical copies exist; "
        f"copies={_quoted(detail)}",
        file=sys.stderr,
    )
    digests = {digest for _, digest in managed}
    if len(digests) > 1:
        print(
            "WARNING DIVERGENT_SIBLING_MANIFESTS: status/update applies only to explicitly selected destinations; "
            f"copies={_quoted(detail)}",
            file=sys.stderr,
        )


def _validate_skill_frontmatter(path: Path) -> None:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise AriInstallError(f"cannot read staged SKILL.md: {exc}") from exc
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise AriInstallError("SKILL.md must begin with YAML frontmatter")
    try:
        end = next(index for index, line in enumerate(lines[1:], 1) if line.strip() == "---")
    except StopIteration as exc:
        raise AriInstallError("SKILL.md frontmatter is not closed") from exc
    fields: dict[str, str] = {}
    for line in lines[1:end]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if ":" not in line:
            raise AriInstallError(f"malformed SKILL.md frontmatter line: {line!r}")
        key, value = line.split(":", 1)
        key = key.strip()
        if key in fields:
            raise AriInstallError(f"duplicate SKILL.md frontmatter key: {key}")
        fields[key] = value.strip().strip("\"'")
    if set(fields) != {"name", "description"}:
        raise AriInstallError("SKILL.md frontmatter must contain only name and description")
    if fields["name"] != "ari" or not fields["description"]:
        raise AriInstallError("SKILL.md frontmatter must name ari and include a description")


def _validate_staged_references(stage: Path) -> None:
    skill = (stage / "SKILL.md").read_text(encoding="utf-8")
    for target in re.findall(r"\]\(([^)]+)\)", skill):
        target = target.split("#", 1)[0]
        if not target or "://" in target or target.startswith("#"):
            continue
        relative = _validate_relative_path(target)
        candidate = stage.joinpath(*relative.split("/"))
        if not candidate.is_file():
            raise AriInstallError(f"SKILL.md reference is absent from staged payload: {target}")
    for required in sorted(path for path in REQUIRED_PAYLOAD if path.startswith("references/")):
        if not stage.joinpath(*required.split("/")).is_file():
            raise AriInstallError(f"required staged reference is missing: {required}")


def _validate_staged_scripts(stage: Path, manifest: Manifest) -> None:
    for relative in manifest.files:
        path = stage.joinpath(*relative.split("/"))
        if relative.endswith(".py"):
            try:
                ast.parse(path.read_text(encoding="utf-8"), filename=relative)
            except (OSError, UnicodeError, SyntaxError) as exc:
                raise AriInstallError(f"invalid staged Python script {relative}: {exc}") from exc
    try:
        result = subprocess.run(
            ["sh", "-n", str(stage / "install.sh")],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise AriInstallError(f"cannot syntax-check staged install.sh: {exc}") from exc
    if result.returncode:
        raise AriInstallError(f"invalid staged install.sh: {result.stderr.strip()}")


def _validate_stage(stage: Path, manifest: Manifest) -> None:
    entries, symlinks = _walk_payload_entries(stage)
    expected = set(manifest.files) | {MANIFEST_NAME, METADATA_NAME, STAGE_MARKER}
    missing = sorted(expected - entries)
    extra = sorted(entries - expected)
    if missing or extra:
        raise AriInstallError(f"staged payload mismatch; missing={missing} unknown={extra}")
    payload_symlinks = sorted(symlinks & set(manifest.files))
    if payload_symlinks:
        raise AriInstallError(f"copy-mode stage contains symlinks: {payload_symlinks}")
    _verify_payload_tree(stage, manifest)
    if _sha256_file(stage / MANIFEST_NAME) != manifest.digest:
        raise AriInstallError("staged payload manifest digest mismatch")
    _validate_skill_frontmatter(stage / "SKILL.md")
    _validate_staged_references(stage)
    _validate_staged_scripts(stage, manifest)
    if sum(1 for entry in entries if PurePosixPath(entry).name == "SKILL.md") != 1:
        raise AriInstallError("staged payload must contain exactly one SKILL.md")


def _write_private(path: Path, data: bytes, *, executable: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_bytes(data)
    os.chmod(path, 0o700 if executable else 0o600)


def _write_stage_file_at(
    stage_fd: int,
    relative: str,
    data: bytes,
    *,
    executable: bool = False,
) -> None:
    """Create one staged file through no-follow directory descriptors."""

    pure = PurePosixPath(_validate_relative_path(relative))
    parent_fd = os.dup(stage_fd)
    try:
        for component in pure.parts[:-1]:
            try:
                os.mkdir(component, mode=0o700, dir_fd=parent_fd)
            except FileExistsError:
                pass
            next_fd = os.open(component, _directory_flags(), dir_fd=parent_fd)
            os.close(parent_fd)
            parent_fd = next_fd
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        descriptor = os.open(
            pure.name,
            flags,
            0o700 if executable else 0o600,
            dir_fd=parent_fd,
        )
        try:
            with os.fdopen(descriptor, "wb", closefd=False) as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        finally:
            os.close(descriptor)
        os.fsync(parent_fd)
    finally:
        os.close(parent_fd)


def _metadata_for(
    payload: Payload,
    destination: Destination,
    *,
    scope: str,
    project: str | None,
    transaction_id: str,
) -> dict[str, Any]:
    return {
        "schema": INSTALL_SCHEMA,
        "skill": "ari",
        "source": payload.source,
        "source_kind": payload.source_kind,
        "ref": payload.ref,
        "commit": payload.commit,
        "commit_kind": payload.commit_kind,
        "payload_manifest_sha256": payload.manifest.digest,
        "files": payload.manifest.files,
        "target": destination.target,
        "target_aliases": list(destination.aliases),
        "mode": "copy",
        "dirty_source": payload.dirty_source,
        "dirty_source_state": payload.dirty_source_state,
        "installed_at": _utc_now(),
        "destination": str(destination.path),
        "scope": scope,
        "project": str(_absolute(Path(project))) if project else None,
        "transaction_id": transaction_id,
    }


def _stage_target(
    payload: Payload,
    destination: Destination,
    state: InstallState,
    *,
    scope: str,
    project: str | None,
    transaction_id: str,
    parent_guard: _DirectoryGuard | None = None,
    destination_custody: str | None = None,
) -> StagedTarget:
    parent = destination.path.parent
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if parent_guard is not None:
        parent_guard.verify()
        for _ in range(1000):
            stage_name = f".ari-stage-{uuid.uuid4().hex}"
            try:
                os.mkdir(stage_name, mode=0o700, dir_fd=parent_guard.fd)
            except FileExistsError:
                continue
            stage = parent_guard.path / stage_name
            break
        else:
            raise AriInstallError(f"cannot allocate a unique stage under {parent_guard.path}")
    else:
        stage = Path(tempfile.mkdtemp(prefix=".ari-stage-", dir=parent))
        stage_name = stage.name
        os.chmod(stage, 0o700)
    marker = {
        "schema": STAGE_SCHEMA,
        "skill": "ari",
        "destination": str(destination.path),
        "transaction_id": transaction_id,
        "created_at": _utc_now(),
    }
    stage_fd: int | None = None
    try:
        if parent_guard is not None:
            stage_fd = os.open(stage_name, _directory_flags(), dir_fd=parent_guard.fd)
            os.fchmod(stage_fd, 0o700)
            _write_stage_file_at(stage_fd, STAGE_MARKER, _canonical_json(marker))
        else:
            _write_private(stage / STAGE_MARKER, _canonical_json(marker))
        for relative in payload.manifest.files:
            source = payload.root.joinpath(*relative.split("/"))
            executable = relative == "install.sh" or relative.startswith("scripts/")
            if stage_fd is not None:
                _write_stage_file_at(stage_fd, relative, source.read_bytes(), executable=executable)
            else:
                target = stage.joinpath(*relative.split("/"))
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                shutil.copyfile(source, target, follow_symlinks=False)
                os.chmod(target, 0o700 if executable else 0o600)
        if stage_fd is not None:
            _write_stage_file_at(stage_fd, MANIFEST_NAME, payload.manifest.raw)
        else:
            _write_private(stage / MANIFEST_NAME, payload.manifest.raw)
        metadata = _metadata_for(
            payload,
            destination,
            scope=scope,
            project=project,
            transaction_id=transaction_id,
        )
        if stage_fd is not None:
            _write_stage_file_at(stage_fd, METADATA_NAME, _canonical_json(metadata))
            os.fsync(stage_fd)
            os.close(stage_fd)
            stage_fd = None
            parent_guard.verify()
        else:
            _write_private(stage / METADATA_NAME, _canonical_json(metadata))
        _validate_stage(stage, payload.manifest)
        if parent_guard is not None:
            parent_guard.verify()
        return StagedTarget(
            destination=destination,
            stage=stage,
            state=state,
            parent_guard=parent_guard,
            destination_custody=destination_custody,
            stage_name=stage_name,
        )
    except BaseException:
        if stage_fd is not None:
            os.close(stage_fd)
        try:
            _remove_stage_if_owned(stage, transaction_id, guard=parent_guard)
        except AriInstallError:
            pass
        raise


def _remove_stage_if_owned(
    path: Path,
    transaction_id: str,
    *,
    guard: _DirectoryGuard | None = None,
) -> None:
    if guard is not None:
        guard.verify()
    marker = path / STAGE_MARKER
    try:
        document = _strict_json(marker.read_bytes(), STAGE_MARKER)
    except (OSError, AriInstallError):
        return
    if (
        document.get("schema") == STAGE_SCHEMA
        and document.get("skill") == "ari"
        and document.get("transaction_id") == transaction_id
        and path.is_dir()
        and not path.is_symlink()
    ):
        if guard is not None:
            _rmtree_at(guard.fd, path.name)
            guard.verify()
        else:
            shutil.rmtree(path)


def _cleanup_stale_stages(parent: Path) -> None:
    """Do not trust a public marker as authority to recursively delete data.

    Current-process stages are removed through ``_remove_stage_if_owned`` with
    an in-memory transaction nonce. A marker left by an interrupted process is
    discoverable but forgeable, so automatic stale deletion is intentionally
    disabled; a future authenticated journal may safely reclaim it.
    """

    del parent


@contextlib.contextmanager
def _transaction_lock(*, dry_run: bool) -> Iterator[None]:
    if dry_run:
        yield
        return
    if fcntl is None:
        raise AriInstallError("native Windows installation is not supported; use WSL")
    home = _home()
    state_base = _env_path("ARI_STATE_HOME", _env_path("XDG_STATE_HOME", home / ".local" / "state"))
    state_root = _absolute(state_base) / "ari"
    state_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(state_root, 0o700)
    except OSError:
        pass
    lock_path = state_root / "install.lock"
    with lock_path.open("a+b") as handle:
        os.chmod(lock_path, 0o600)
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise AriInstallError("another ARI installer transaction is active") from exc
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _backup_path(destination: Path) -> Path:
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return destination.parent / f".{destination.name}.backup.{stamp}.{uuid.uuid4().hex[:8]}"


def _remove_new_install(
    path: Path,
    transaction_id: str,
    *,
    guard: _DirectoryGuard | None = None,
    expected_custody: str | None = None,
) -> None:
    if expected_custody is not None and _destination_custody(path, guard) != expected_custody:
        raise AriInstallError(f"rollback preserved a concurrently edited destination: {path}")
    if path.is_symlink() or not path.is_dir():
        raise AriInstallError(f"rollback cannot prove newly installed destination ownership: {path}")
    metadata, _ = _load_install_metadata(
        path / METADATA_NAME,
        Destination(path=path, target="rollback", aliases=(), expected_root=None, explicit=True),
    )
    if metadata is None or metadata.get("transaction_id") != transaction_id:
        raise AriInstallError(f"rollback ownership marker mismatch: {path}")
    if guard is not None:
        guard.verify()
        _rmtree_at(guard.fd, path.name)
        guard.verify()
    else:
        shutil.rmtree(path)


def _guard_entry_exists(guard: _DirectoryGuard, name: str) -> bool:
    guard.verify()
    try:
        os.stat(name, dir_fd=guard.fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _swap_staged(staged: Sequence[StagedTarget], *, force: bool, transaction_id: str) -> list[Path]:
    swapped: list[tuple[StagedTarget, Path | None, str]] = []
    try:
        for item in staged:
            destination = item.destination.path
            guard = item.parent_guard
            if guard is not None:
                guard.verify()
            if item.destination_custody is not None:
                current_custody = _destination_custody(destination, guard)
                if current_custody != item.destination_custody:
                    raise AriInstallError(f"destination changed after staging: {destination}")
            # Re-validate every staged byte at the last boundary before the
            # ownership marker is removed and the directory becomes visible.
            if guard is not None:
                manifest = parse_manifest(
                    _read_regular_nofollow(
                        item.stage / MANIFEST_NAME,
                        "staged payload manifest",
                    )
                )
                _validate_stage(item.stage, manifest)
            backup: Path | None = None
            destination_exists = (
                _guard_entry_exists(guard, destination.name)
                if guard is not None
                else destination.exists() or destination.is_symlink()
            )
            if destination_exists:
                backup = _backup_path(destination)
                if guard is not None:
                    os.replace(
                        destination.name,
                        backup.name,
                        src_dir_fd=guard.fd,
                        dst_dir_fd=guard.fd,
                    )
                else:
                    os.replace(destination, backup)
                if (
                    item.destination_custody is not None
                    and _destination_custody(backup, guard) != item.destination_custody
                ):
                    # The old tree changed in the final custody-to-rename
                    # window. Restore it when the destination is still absent;
                    # otherwise preserve the backup and fail without deleting
                    # either owner-controlled tree.
                    destination_absent = (
                        not _guard_entry_exists(guard, destination.name)
                        if guard is not None
                        else not destination.exists()
                    )
                    if destination_absent:
                        if guard is not None:
                            os.replace(
                                backup.name,
                                destination.name,
                                src_dir_fd=guard.fd,
                                dst_dir_fd=guard.fd,
                            )
                        else:
                            os.replace(backup, destination)
                    raise AriInstallError(
                        f"destination changed during replacement swap: {destination}"
                    )
            try:
                if guard is not None:
                    stage_name = item.stage_name or item.stage.name
                    stage_fd = os.open(stage_name, _directory_flags(), dir_fd=guard.fd)
                    try:
                        os.unlink(STAGE_MARKER, dir_fd=stage_fd)
                        os.fsync(stage_fd)
                    finally:
                        os.close(stage_fd)
                    guard.verify()
                    os.replace(
                        stage_name,
                        destination.name,
                        src_dir_fd=guard.fd,
                        dst_dir_fd=guard.fd,
                    )
                    os.fsync(guard.fd)
                    guard.verify()
                else:
                    (item.stage / STAGE_MARKER).unlink()
                    os.replace(item.stage, destination)
            except BaseException:
                destination_absent = (
                    not _guard_entry_exists(guard, destination.name)
                    if guard is not None
                    else not destination.exists()
                )
                if backup is not None and destination_absent:
                    if guard is not None:
                        os.replace(
                            backup.name,
                            destination.name,
                            src_dir_fd=guard.fd,
                            dst_dir_fd=guard.fd,
                        )
                    else:
                        os.replace(backup, destination)
                raise
            installed_custody = _destination_custody(destination, guard)
            swapped.append((item, backup, installed_custody))
    except BaseException as original:
        rollback_errors: list[str] = []
        for item, backup, installed_custody in reversed(swapped):
            try:
                guard = item.parent_guard
                destination_present = (
                    _guard_entry_exists(guard, item.destination.path.name)
                    if guard is not None
                    else item.destination.path.exists() or item.destination.path.is_symlink()
                )
                if destination_present:
                    _remove_new_install(
                        item.destination.path,
                        transaction_id,
                        guard=guard,
                        expected_custody=installed_custody,
                    )
                if backup is not None:
                    if guard is not None:
                        if _guard_entry_exists(guard, item.destination.path.name):
                            raise AriInstallError(
                                f"rollback refused to overwrite recreated destination: {item.destination.path}"
                            )
                        os.replace(
                            backup.name,
                            item.destination.path.name,
                            src_dir_fd=guard.fd,
                            dst_dir_fd=guard.fd,
                        )
                    else:
                        os.replace(backup, item.destination.path)
            except BaseException as exc:
                rollback_errors.append(f"{item.destination.path}: {exc}")
        if rollback_errors:
            raise AriInstallError(
                f"transaction failed ({original}); rollback also failed: {rollback_errors}"
            ) from original
        raise
    finally:
        for item in staged:
            try:
                _remove_stage_if_owned(item.stage, transaction_id, guard=item.parent_guard)
            except AriInstallError:
                pass

    # Every target is now committed. Backup deletion is post-commit cleanup,
    # not part of the rollback-capable phase: deleting one backup destroys the
    # ability to roll that target back. A later cleanup failure must therefore
    # retain the remaining backup and report it, never attempt a partial
    # rollback that depends on an already-deleted directory.
    preserved: list[Path] = []
    for item, backup, _ in swapped:
        if backup is None:
            continue
        if force:
            preserved.append(backup)
            continue
        try:
            if (
                item.destination_custody is not None
                and _destination_custody(backup, item.parent_guard)
                != item.destination_custody
            ):
                raise AriInstallError(f"replacement backup changed after swap: {backup}")
            if item.parent_guard is not None:
                item.parent_guard.verify()
                _rmtree_at(item.parent_guard.fd, backup.name)
                item.parent_guard.verify()
            else:
                shutil.rmtree(backup)
        except Exception as exc:
            preserved.append(backup)
            print(
                f"WARNING BACKUP_CLEANUP_FAILED path={_quoted(str(backup))} "
                f"reason={_quoted(str(exc))} transaction=committed",
                file=sys.stderr,
            )
    return preserved


def _uninstall_transaction(
    states: Sequence[InstallState],
    *,
    force: bool,
    parent_guards: Mapping[Path, _DirectoryGuard] | None = None,
    expected_custody: Mapping[Path, str] | None = None,
) -> list[Path]:
    moved: list[tuple[InstallState, Path, _DirectoryGuard | None, str | None]] = []
    try:
        for state in states:
            destination = state.destination.path
            guard = parent_guards.get(destination.parent) if parent_guards is not None else None
            expected = expected_custody.get(destination) if expected_custody is not None else None
            if guard is not None:
                guard.verify()
                if expected is not None and _destination_custody(destination, guard) != expected:
                    raise AriInstallError(f"destination changed before uninstall swap: {destination}")
            backup = _backup_path(destination)
            if guard is not None:
                os.replace(
                    destination.name,
                    backup.name,
                    src_dir_fd=guard.fd,
                    dst_dir_fd=guard.fd,
                )
                os.fsync(guard.fd)
                guard.verify()
            else:
                os.replace(destination, backup)
            moved.append((state, backup, guard, expected))
            if expected is not None and _destination_custody(backup, guard) != expected:
                raise AriInstallError(f"destination changed during uninstall swap: {destination}")
    except BaseException as original:
        rollback_errors: list[str] = []
        for state, backup, guard, _ in reversed(moved):
            try:
                destination = state.destination.path
                if guard is not None:
                    guard.verify()
                    if _guard_entry_exists(guard, destination.name):
                        raise AriInstallError(
                            f"rollback refused to overwrite recreated destination: {destination}"
                        )
                    if _guard_entry_exists(guard, backup.name):
                        os.replace(
                            backup.name,
                            destination.name,
                            src_dir_fd=guard.fd,
                            dst_dir_fd=guard.fd,
                        )
                        os.fsync(guard.fd)
                        guard.verify()
                elif not destination.exists() and backup.exists():
                    os.replace(backup, destination)
            except BaseException as exc:
                rollback_errors.append(f"{state.destination.path}: {exc}")
        if rollback_errors:
            raise AriInstallError(
                f"uninstall failed ({original}); rollback also failed: {rollback_errors}"
            ) from original
        raise

    # All selected destinations are now atomically absent. As with install,
    # deleting backups is post-commit cleanup and cannot safely re-enter the
    # rollback path after any earlier deletion succeeds.
    preserved: list[Path] = []
    for _, backup, guard, expected in moved:
        if force:
            preserved.append(backup)
            continue
        try:
            if expected is not None and _destination_custody(backup, guard) != expected:
                raise AriInstallError(f"uninstall backup changed after swap: {backup}")
            if guard is not None:
                guard.verify()
                _rmtree_at(guard.fd, backup.name)
                guard.verify()
            else:
                shutil.rmtree(backup)
        except Exception as exc:
            preserved.append(backup)
            print(
                f"WARNING BACKUP_CLEANUP_FAILED path={_quoted(str(backup))} "
                f"reason={_quoted(str(exc))} transaction=committed",
                file=sys.stderr,
            )
    return preserved


def _status_one(
    state: InstallState,
    *,
    offline: bool,
    trusted_source: str | None = None,
    trusted_ref: str | None = None,
    trace: dict[str, Any] | None = None,
) -> str:
    if trace is not None:
        trace.clear()
        trace.update(
            {
                "network_used": False,
                "remote_commit": None,
                "trusted_manifest_sha256": None,
            }
        )
    destination = _quoted(str(state.destination.path))
    if trusted_ref is not None and trusted_source is None:
        return (
            f"ERROR destination={destination} reason=PROVENANCE_MISMATCH "
            "detail=trusted_ref_requires_trusted_source remote_lookup=skipped"
        )
    if state.kind != "managed":
        return f"UNMANAGED destination={destination} reason={_quoted(state.reason)}"
    if state.locally_changed:
        return f"LOCAL_CHANGED destination={destination} {_changes_text(state)}"
    assert state.metadata is not None
    metadata = state.metadata
    if metadata.get("dirty_source") is True or metadata.get("dirty_source_state") == "dirty":
        return (
            f"LOCAL_SOURCE_DIRTY destination={destination} installed={metadata.get('commit')} "
            f"source={_quoted(metadata.get('source'))}"
        )
    source = metadata.get("source")
    source_kind = metadata.get("source_kind")
    ref = metadata.get("ref")
    installed = metadata.get("commit")
    if not all(isinstance(value, str) and value for value in (source, source_kind, ref, installed)):
        return f"ERROR destination={destination} reason={_quoted('install metadata omits source/ref/commit') }"
    if trusted_source is not None:
        expected_ref = trusted_ref or DEFAULT_REF
        if source != trusted_source or ref != expected_ref:
            return (
                f"ERROR destination={destination} reason=PROVENANCE_MISMATCH "
                f"expected_source={_quoted(trusted_source)} expected_ref={_quoted(expected_ref)} "
                f"installed_source={_quoted(source)} installed_ref={_quoted(ref)} remote_lookup=skipped"
            )
    if source_kind == "local":
        local = Path(source)
        if local.is_symlink():
            return f"LOCAL_SOURCE_DIRTY destination={destination} reason={_quoted('local source root is a symlink')}"
        try:
            current_manifest = parse_manifest(
                _read_regular_nofollow(
                    local / MANIFEST_NAME,
                    "local source payload manifest",
                )
            )
            _verify_payload_tree(local.resolve(strict=True), current_manifest)
        except (OSError, AriInstallError) as exc:
            return f"LOCAL_SOURCE_DIRTY destination={destination} reason={_quoted(str(exc))}"
        _, dirty = _local_git_state(local)
        if dirty:
            return f"LOCAL_SOURCE_DIRTY destination={destination} source={_quoted(source)}"
        if current_manifest.digest != metadata.get("payload_manifest_sha256"):
            return (
                f"UPDATE_AVAILABLE destination={destination} installed={installed} "
                f"latest_manifest={current_manifest.digest} source={_quoted(source)}"
            )
        return f"UP_TO_DATE destination={destination} installed={installed} source={_quoted(source)}"
    if offline:
        return (
            f"UP_TO_DATE destination={destination} installed={installed} "
            "remote_freshness=offline-unverified"
        )
    try:
        if trace is not None:
            trace["network_used"] = True
        latest = _resolve_remote_commit(source, ref, None)
        trusted_manifest = _remote_manifest_at_commit(source, latest)
        if trace is not None:
            trace["remote_commit"] = latest
            trace["trusted_manifest_sha256"] = trusted_manifest.digest
    except AriInstallError as exc:
        # Remote freshness is advisory.  Local integrity remains useful and the
        # command deliberately exits successfully after reporting this error.
        return (
            f"ERROR destination={destination} local_integrity=UP_TO_DATE "
            f"remote_freshness=unavailable reason={_quoted(str(exc))}"
        )
    if latest != installed:
        return (
            f"UPDATE_AVAILABLE destination={destination} installed={installed} "
            f"latest={latest} latest_manifest={trusted_manifest.digest} "
            f"ref={_quoted(ref)} source={_quoted(source)}"
        )
    installed_manifest = metadata.get("payload_manifest_sha256")
    installed_files = metadata.get("files")
    if installed_manifest != trusted_manifest.digest or installed_files != trusted_manifest.files:
        return (
            f"LOCAL_CHANGED destination={destination} reason=TRUSTED_PAYLOAD_MISMATCH "
            f"commit={latest} installed_manifest={_quoted(installed_manifest)} "
            f"trusted_manifest={trusted_manifest.digest} source={_quoted(source)}"
        )
    return (
        f"UP_TO_DATE destination={destination} installed={installed} "
        f"manifest={trusted_manifest.digest} ref={_quoted(ref)} source={_quoted(source)}"
    )


def _sanitise_receipt_source(value: str | None) -> str | None:
    """Return useful source provenance without persisting URL credentials."""

    if value is None:
        return None
    raw = value.strip()
    if not raw:
        return None
    if raw.startswith(("http://", "https://", "ssh://")):
        try:
            parsed = urllib.parse.urlsplit(raw)
            hostname = parsed.hostname or "unknown-host"
            port = f":{parsed.port}" if parsed.port is not None else ""
        except ValueError:
            return "remote:malformed-source"
        return urllib.parse.urlunsplit((parsed.scheme, hostname + port, parsed.path, "", ""))
    scp_like = re.fullmatch(r"(?:[^@/:]+@)?([^:/?#]+):([^?#]+)(?:[?#].*)?", raw)
    if scp_like and ("@" in raw or raw.startswith("git")):
        hostname, source_path = scp_like.groups()
        return f"ssh-scp://{hostname}/{source_path.lstrip('/')}"
    candidate = Path(raw).expanduser()
    if candidate.is_absolute() or "/" in raw or "\\" in raw:
        return f"local:{candidate.name or 'source'}"
    return raw[:256]


def _sanitise_receipt_ref(value: str | None) -> str | None:
    if value is None:
        return None
    raw = value.strip()
    if not raw:
        return None
    if len(raw) <= 256 and re.fullmatch(r"[A-Za-z0-9._/-]+", raw):
        return raw
    return "redacted"


def _status_result(status_line: str) -> tuple[str, str]:
    """Convert human status text to the closed machine result vocabulary."""

    token = status_line.split(maxsplit=1)[0] if status_line else "ERROR"
    if "reason=PROVENANCE_MISMATCH" in status_line:
        return "provenance_mismatch", "PROVENANCE_MISMATCH"
    if "reason=TRUSTED_PAYLOAD_MISMATCH" in status_line:
        return "local_changed", "TRUSTED_PAYLOAD_MISMATCH"
    if token == "ERROR" and "remote_freshness=unavailable" not in status_line:
        return "error", "INSTALL_METADATA_INVALID"
    mapping = {
        "UP_TO_DATE": ("up_to_date", "UP_TO_DATE"),
        "UPDATE_AVAILABLE": ("update_available", "UPDATE_AVAILABLE"),
        "LOCAL_CHANGED": ("local_changed", "LOCAL_PAYLOAD_CHANGED"),
        "LOCAL_SOURCE_DIRTY": ("local_source_dirty", "LOCAL_SOURCE_DIRTY"),
        "UNMANAGED": ("unmanaged", "UNMANAGED"),
        "ERROR": ("error", "REMOTE_FRESHNESS_UNAVAILABLE"),
    }
    return mapping.get(token, ("error", "UNRECOGNIZED_STATUS"))


def _destination_identity(path: Path) -> dict[str, Any]:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return {
            "device": None,
            "inode": None,
            "kind": "absent",
            "mode": None,
        }
    if stat.S_ISDIR(info.st_mode):
        kind = "directory"
    elif stat.S_ISREG(info.st_mode):
        kind = "file"
    elif stat.S_ISLNK(info.st_mode):
        kind = "symlink"
    else:
        kind = "special"
    return {
        "device": info.st_dev,
        "inode": info.st_ino,
        "kind": kind,
        "mode": stat.S_IMODE(info.st_mode),
    }


def _optional_control_digest(path: Path, label: str) -> str | None:
    try:
        return _sha256_bytes(_read_regular_nofollow(path, label))
    except (OSError, AriInstallError):
        return None


def _status_receipt(
    destination: Destination,
    *,
    offline: bool,
    trusted_source: str | None,
    trusted_ref: str | None,
) -> tuple[str, dict[str, Any]]:
    """Evaluate one destination and bind the result to stable local custody."""

    identity_before = _destination_identity(destination.path)
    custody_before = _destination_custody(destination.path)
    state = inspect_destination(destination)
    trace: dict[str, Any] = {}
    status_line = _status_one(
        state,
        offline=offline,
        trusted_source=trusted_source,
        trusted_ref=trusted_ref,
        trace=trace,
    )
    custody_after = _destination_custody(destination.path)
    identity_after = _destination_identity(destination.path)
    if custody_before != custody_after or identity_before != identity_after:
        raise AriInstallError(
            f"destination changed while creating update receipt: {destination.path}"
        )

    metadata = state.metadata if isinstance(state.metadata, dict) else {}
    files = metadata.get("files")
    files_sha256 = (
        _sha256_bytes(
            json.dumps(
                files,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
        )
        if isinstance(files, dict)
        else None
    )
    status, reason = _status_result(status_line)
    local_integrity_status = status
    if status == "provenance_mismatch":
        local_integrity_status = "up_to_date"
    if status == "error" and "local_integrity=UP_TO_DATE" in status_line:
        local_integrity_status = "up_to_date"
    if (
        offline
        and metadata.get("source_kind") == "remote"
        and status == "up_to_date"
    ):
        # The human line preserves the longstanding offline integrity wording,
        # but a machine consumer must never confuse it with remote freshness.
        status = "not_checked"
        reason = "REMOTE_FRESHNESS_NOT_CHECKED"
    if metadata.get("source_kind") == "local" and status in {
        "up_to_date",
        "update_available",
    }:
        freshness = "local-verified"
    elif offline:
        freshness = "offline-unverified"
    elif trace.get("network_used") is True:
        freshness = "unavailable" if status == "error" else "remote-verified"
    else:
        freshness = "not-attempted"
    requested_ref = trusted_ref or (DEFAULT_REF if trusted_source is not None else None)
    receipt: dict[str, Any] = {
        "checked_at": _utc_now(),
        "destination": {
            "identity": identity_after,
            "path": str(destination.path),
            "target": destination.target,
        },
        "installed": {
            "commit": metadata.get("commit") if isinstance(metadata.get("commit"), str) else None,
            "metadata_sha256": _optional_control_digest(
                destination.path / METADATA_NAME,
                "installed ownership metadata",
            ),
            "payload_custody_sha256": custody_after,
            "payload_files_sha256": files_sha256,
            "payload_manifest_file_sha256": _optional_control_digest(
                destination.path / MANIFEST_NAME,
                "installed payload manifest",
            ),
            "payload_manifest_sha256": (
                metadata.get("payload_manifest_sha256")
                if isinstance(metadata.get("payload_manifest_sha256"), str)
                else None
            ),
            "state": state.kind,
        },
        "mode": "offline" if offline else "online",
        "network": {
            "freshness": freshness,
            "used": trace.get("network_used") is True,
        },
        "result": {
            "local_integrity_status": local_integrity_status,
            "reason": reason,
            "status": status,
            "status_line_sha256": _sha256_bytes(status_line.encode("utf-8")),
        },
        "schema": STATUS_RECEIPT_SCHEMA,
        "trusted_request": {
            "ref": _sanitise_receipt_ref(requested_ref),
            "ref_sha256": (
                _sha256_bytes(requested_ref.encode("utf-8"))
                if requested_ref is not None
                else None
            ),
            "source": _sanitise_receipt_source(trusted_source),
            "source_sha256": (
                _sha256_bytes(trusted_source.encode("utf-8"))
                if trusted_source is not None
                else None
            ),
        },
    }
    return status_line, receipt


def _write_status_receipt(path: Path, receipt: Mapping[str, Any], *, force: bool) -> str:
    destination = Path(os.path.abspath(os.path.expanduser(str(path))))
    parent = destination.parent
    if not parent.is_dir():
        raise AriInstallError(f"update receipt parent does not exist: {parent}")
    guard = _DirectoryGuard(parent)
    temporary_name = f".{destination.name}.ari-receipt.{uuid.uuid4().hex}.tmp"
    descriptor: int | None = None
    payload = _canonical_json(receipt)
    published: bytes | None = None
    try:
        guard.verify()
        try:
            existing = os.stat(destination.name, dir_fd=guard.fd, follow_symlinks=False)
        except FileNotFoundError:
            existing = None
        if existing is not None and not force:
            raise AriInstallError(
                f"update receipt already exists; use --force to replace it: {destination}"
            )
        if existing is not None and not stat.S_ISREG(existing.st_mode):
            raise AriInstallError(f"refusing to replace non-regular update receipt: {destination}")
        descriptor = os.open(
            temporary_name,
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
            0o600,
            dir_fd=guard.fd,
        )
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise AriInstallError(f"short write while creating update receipt: {destination}")
            view = view[written:]
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = None
        guard.verify()
        os.replace(
            temporary_name,
            destination.name,
            src_dir_fd=guard.fd,
            dst_dir_fd=guard.fd,
        )
        os.fsync(guard.fd)
        guard.verify()
        published = _read_regular_at(
            guard.fd,
            destination.name,
            "written update receipt",
        )
        guard.verify()
        if published != payload:
            raise AriInstallError(f"update receipt changed after publication: {destination}")
    finally:
        if descriptor is not None:
            os.close(descriptor)
        try:
            os.unlink(temporary_name, dir_fd=guard.fd)
        except FileNotFoundError:
            pass
        guard.close()
    assert published is not None
    return _sha256_bytes(published)


def command_status(
    destinations: Sequence[Destination],
    *,
    offline: bool,
    trusted_source: str | None = None,
    trusted_ref: str | None = None,
    receipt_path: Path | None = None,
    force: bool = False,
) -> int:
    _warn_hermes_duplicate(destinations)
    _warn_duplicate_coherence(destinations)
    if receipt_path is not None:
        if len(destinations) != 1:
            raise AriInstallError(
                "--receipt requires exactly one resolved destination; use --dest for an exact preflight"
            )
        receipt_candidate = Path(
            os.path.abspath(os.path.expanduser(str(receipt_path)))
        ).parent.resolve(strict=False) / Path(receipt_path).expanduser().name
        try:
            receipt_candidate.relative_to(destinations[0].path)
        except ValueError:
            pass
        else:
            raise AriInstallError(
                "--receipt must be outside the ARI installation whose custody it records"
            )
        status_line, receipt = _status_receipt(
            destinations[0],
            offline=offline,
            trusted_source=trusted_source,
            trusted_ref=trusted_ref,
        )
        receipt_sha256 = _write_status_receipt(receipt_path, receipt, force=force)
        print(status_line)
        print(
            f"RECEIPT path={_quoted(str(Path(receipt_path).expanduser().absolute()))} "
            f"sha256={receipt_sha256} schema={STATUS_RECEIPT_SCHEMA}"
        )
        return 0
    for destination in destinations:
        print(
            _status_one(
                inspect_destination(destination),
                offline=offline,
                trusted_source=trusted_source,
                trusted_ref=trusted_ref,
            )
        )
    return 0


def _replacement_allowed(state: InstallState, *, force: bool, command: str) -> None:
    if state.kind == "absent":
        if command == "update" and not force:
            raise AriInstallError(f"refusing update of absent destination: {state.destination.path}")
        return
    if state.kind != "managed" and not force:
        raise AriInstallError(
            f"refusing to replace unmanaged destination without --force: {state.destination.path} ({state.reason})"
        )
    if state.kind == "managed" and state.locally_changed and not force:
        raise AriInstallError(
            f"refusing to replace locally changed install without --force: {state.destination.path}; "
            f"{_changes_text(state)}"
        )


def _idempotent(state: InstallState, payload: Payload) -> bool:
    if state.kind != "managed" or state.locally_changed or state.metadata is None:
        return False
    metadata = state.metadata
    return (
        metadata.get("payload_manifest_sha256") == payload.manifest.digest
        and metadata.get("commit") == payload.commit
        and metadata.get("source") == payload.source
        and metadata.get("ref") == payload.ref
        and metadata.get("mode") == "copy"
    )


def _command_install_or_update_bound(
    command: str,
    destinations: Sequence[Destination],
    *,
    source_option: str | None,
    ref_option: str | None,
    commit_option: str | None,
    scope: str,
    project: str | None,
    force: bool,
    dry_run: bool,
    parent_guards: Mapping[Path, _DirectoryGuard],
) -> int:
    _warn_hermes_duplicate(destinations)
    _warn_duplicate_coherence(destinations)
    states = [inspect_destination(destination) for destination in destinations]
    for state in states:
        _replacement_allowed(state, force=force, command=command)
    if command == "install":
        source = source_option or DEFAULT_SOURCE
        ref = ref_option or DEFAULT_REF
        commit = commit_option
    else:
        # Install metadata lives inside the mutable destination and is an
        # integrity receipt, not an authority to choose update provenance.
        # Requiring an external source choice prevents metadata tampering from
        # redirecting an update to attacker-selected, manifest-valid bytes.
        if source_option is None:
            raise AriInstallError(
                "update requires explicit --source (or ARI_SOURCE); install metadata never authorizes update provenance"
            )
        source = source_option
        ref = ref_option or DEFAULT_REF
        commit = commit_option

    transaction_id = uuid.uuid4().hex
    with tempfile.TemporaryDirectory(prefix="ari-payload-") as scratch_name:
        scratch = Path(scratch_name)
        os.chmod(scratch, 0o700)
        payload = acquire_payload(source, ref, commit, scratch)
        if command == "update":
            provenance_mismatches: list[str] = []
            for state in states:
                if state.kind != "managed" or state.metadata is None:
                    continue
                if (
                    state.metadata.get("source") != payload.source
                    or state.metadata.get("ref") != payload.ref
                ):
                    provenance_mismatches.append(str(state.destination.path))
            if provenance_mismatches and not force:
                raise AriInstallError(
                    "PROVENANCE_MISMATCH: explicit update authority differs from installed metadata for "
                    f"{provenance_mismatches}; review and use --force to reclaim intentionally"
                )
        if command == "update" and payload.dirty_source is True and not force:
            raise AriInstallError("refusing update from a dirty local source without --force")
        if payload.dirty_source is True:
            print("WARNING LOCAL_SOURCE_DIRTY: installing a manifest-valid payload from a dirty checkout", file=sys.stderr)
        pending = [(state.destination, state) for state in states if not _idempotent(state, payload)]
        for state in states:
            if _idempotent(state, payload):
                print(
                    f"UP_TO_DATE destination={_quoted(str(state.destination.path))} "
                    f"installed={payload.commit}"
                )
        if not pending:
            return 0
        if dry_run:
            for destination, state in pending:
                action = "replace" if state.kind != "absent" else "install"
                print(
                    f"DRY_RUN action={action} destination={_quoted(str(destination.path))} "
                    f"commit={payload.commit} manifest={payload.manifest.digest} mode=copy"
                )
            return 0

        staged: list[StagedTarget] = []
        with _transaction_lock(dry_run=False):
            try:
                for destination, state in pending:
                    guard = parent_guards[destination.path.parent]
                    guard.verify()
                    _cleanup_stale_stages(destination.path.parent)
                # Recheck under the lock so a concurrent/manual change between
                # preflight and staging cannot be silently overwritten.
                states_by_path = {state.destination.path: inspect_destination(state.destination) for _, state in pending}
                for destination, prior in pending:
                    guard = parent_guards[destination.path.parent]
                    guard.verify()
                    current = states_by_path[destination.path]
                    if (
                        current.kind != prior.kind
                        or current.missing != prior.missing
                        or current.changed != prior.changed
                        or current.extra != prior.extra
                    ):
                        raise AriInstallError(f"destination changed during transaction preflight: {destination.path}")
                    destination_custody = _destination_custody(destination.path, guard)
                    staged.append(
                        _stage_target(
                            payload,
                            destination,
                            current,
                            scope=scope,
                            project=project,
                            transaction_id=transaction_id,
                            parent_guard=guard,
                            destination_custody=destination_custody,
                        )
                    )
                preserved = _swap_staged(staged, force=force, transaction_id=transaction_id)
            except BaseException:
                for item in staged:
                    try:
                        _remove_stage_if_owned(item.stage, transaction_id, guard=item.parent_guard)
                    except AriInstallError:
                        pass
                raise
        for item in staged:
            verb = "UPDATED" if item.state.kind == "managed" else "INSTALLED"
            print(
                f"{verb} destination={_quoted(str(item.destination.path))} commit={payload.commit} "
                f"manifest={payload.manifest.digest} mode=copy"
            )
        for backup in preserved:
            print(f"BACKUP_PRESERVED path={_quoted(str(backup))}")
        _print_refresh(destinations)
    return 0


def command_install_or_update(
    command: str,
    destinations: Sequence[Destination],
    *,
    source_option: str | None,
    ref_option: str | None,
    commit_option: str | None,
    scope: str,
    project: str | None,
    force: bool,
    dry_run: bool,
) -> int:
    if dry_run:
        return _command_install_or_update_bound(
            command,
            destinations,
            source_option=source_option,
            ref_option=ref_option,
            commit_option=commit_option,
            scope=scope,
            project=project,
            force=force,
            dry_run=True,
            parent_guards={},
        )
    guards: dict[Path, _DirectoryGuard] = {}
    try:
        # Seal parent identity before inspecting destination state or acquiring
        # a possibly slow remote payload. The same handles survive through the
        # final atomic swap.
        for destination in destinations:
            destination.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if destination.path.parent not in guards:
                guards[destination.path.parent] = _DirectoryGuard(destination.path.parent)
        return _command_install_or_update_bound(
            command,
            destinations,
            source_option=source_option,
            ref_option=ref_option,
            commit_option=commit_option,
            scope=scope,
            project=project,
            force=force,
            dry_run=False,
            parent_guards=guards,
        )
    finally:
        for guard in guards.values():
            guard.close()


def _print_refresh(destinations: Sequence[Destination]) -> None:
    targets = {destination.target for destination in destinations}
    if targets & {"shared", "explicit", "installed"}:
        print("REFRESH shared: restart/refresh Codex if cached; in Gemini use /skills reload when applicable")
    if "claude" in targets:
        print("REFRESH claude: normally hot-reloads; restart if the skills root was newly created")
    if "hermes" in targets:
        print("REFRESH hermes: use /reload-skills")


def _command_uninstall_bound(
    destinations: Sequence[Destination],
    *,
    force: bool,
    dry_run: bool,
    parent_guards: Mapping[Path, _DirectoryGuard],
) -> int:
    _warn_hermes_duplicate(destinations)
    _warn_duplicate_coherence(destinations)
    states = [inspect_destination(destination) for destination in destinations]
    removable: list[InstallState] = []
    for state in states:
        if state.kind == "absent":
            print(f"UNMANAGED destination={_quoted(str(state.destination.path))} reason={_quoted(state.reason)}")
            continue
        if state.kind != "managed" and not force:
            raise AriInstallError(
                f"refusing to uninstall unmanaged destination without --force: {state.destination.path}"
            )
        if state.kind == "managed" and state.locally_changed and not force:
            raise AriInstallError(
                f"refusing to uninstall locally changed install without --force: {state.destination.path}; "
                f"{_changes_text(state)}"
            )
        # Generated targets are exact known ARI skill roots.  Arbitrary paths
        # are removable only because --dest made the operator's choice exact.
        if not state.destination.explicit:
            expected = state.destination.expected_root / "ari" if state.destination.expected_root else None
            if expected is None or state.destination.path != _destination_path(expected):
                raise AriInstallError(f"cannot prove expected skills-root destination: {state.destination.path}")
        removable.append(state)
    if dry_run:
        for state in removable:
            print(f"DRY_RUN action=uninstall destination={_quoted(str(state.destination.path))}")
        return 0
    if not removable:
        return 0
    initial_custody: dict[Path, str] = {}
    for state in removable:
        guard = parent_guards[state.destination.path.parent]
        guard.verify()
        initial_custody[state.destination.path] = _destination_custody(
            state.destination.path,
            guard,
        )
    with _transaction_lock(dry_run=False):
        for prior in removable:
            guard = parent_guards[prior.destination.path.parent]
            guard.verify()
            if (
                _destination_custody(prior.destination.path, guard)
                != initial_custody[prior.destination.path]
            ):
                raise AriInstallError(
                    f"destination changed during uninstall preflight: {prior.destination.path}"
                )
            current = inspect_destination(prior.destination)
            if (
                current.kind != prior.kind
                or current.missing != prior.missing
                or current.changed != prior.changed
                or current.extra != prior.extra
            ):
                raise AriInstallError(f"destination changed during uninstall preflight: {prior.destination.path}")
        preserved = _uninstall_transaction(
            removable,
            force=force,
            parent_guards=parent_guards,
            expected_custody=initial_custody,
        )
    for state in removable:
        print(f"UNINSTALLED destination={_quoted(str(state.destination.path))}")
    for backup in preserved:
        print(f"BACKUP_PRESERVED path={_quoted(str(backup))}")
    return 0


def command_uninstall(destinations: Sequence[Destination], *, force: bool, dry_run: bool) -> int:
    if dry_run:
        return _command_uninstall_bound(
            destinations,
            force=force,
            dry_run=True,
            parent_guards={},
        )
    guards: dict[Path, _DirectoryGuard] = {}
    try:
        # Bind parents before ownership inspection so a rename/symlink redirect
        # cannot retarget a later recursive removal.
        for destination in destinations:
            parent = destination.path.parent
            if not parent.is_dir():
                continue
            if parent not in guards:
                guards[parent] = _DirectoryGuard(parent)
        return _command_uninstall_bound(
            destinations,
            force=force,
            dry_run=False,
            parent_guards=guards,
        )
    finally:
        for guard in guards.values():
            guard.close()


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise AriInstallError(f"{name} must be a boolean value")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Secure portable installer and update checker for Agentic Resonance Imaging (ARI)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Environment mirrors: ARI_TARGETS, ARI_SCOPE, ARI_PROJECT, ARI_DEST, "
            "ARI_SOURCE, ARI_REF, ARI_COMMIT, ARI_DRY_RUN, ARI_FORCE, ARI_OFFLINE, "
            "ARI_UPDATE_RECEIPT.\n"
            "CLI arguments take precedence. Native Windows is not claimed; use WSL."
        ),
    )
    parser.add_argument("command", nargs="?", choices=("install", "status", "update", "uninstall"), default="status")
    parser.add_argument("--targets", default=os.environ.get("ARI_TARGETS"), help="auto|all|shared,claude,hermes (aliases supported)")
    parser.add_argument("--scope", choices=("user", "project"), default=os.environ.get("ARI_SCOPE", "user"))
    parser.add_argument("--project", default=os.environ.get("ARI_PROJECT"), help="project root for project scope")
    parser.add_argument("--dest", default=os.environ.get("ARI_DEST"), help="one exact external destination")
    parser.add_argument(
        "--source",
        default=os.environ.get("ARI_SOURCE"),
        help=(
            "trusted status authority or required update source (install default: "
            f"{DEFAULT_SOURCE})"
        ),
    )
    parser.add_argument(
        "--ref",
        default=os.environ.get("ARI_REF"),
        help=f"trusted/update source ref (default with explicit source: {DEFAULT_REF})",
    )
    parser.add_argument("--commit", default=os.environ.get("ARI_COMMIT"), help="full 40-hex immutable source commit")
    parser.add_argument("--dry-run", action="store_true", default=_env_bool("ARI_DRY_RUN"))
    parser.add_argument("--force", action="store_true", default=_env_bool("ARI_FORCE"))
    parser.add_argument("--offline", action="store_true", default=_env_bool("ARI_OFFLINE"), help="skip remote freshness resolution for status")
    parser.add_argument(
        "--receipt",
        default=os.environ.get("ARI_UPDATE_RECEIPT"),
        help="status only: atomically write one hash-bound ari.update-preflight.v1 receipt",
    )
    parser.add_argument("--apply", action="store_true", help="compatibility alias: apply an update instead of checking status")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    if os.name == "nt":
        print("ARI_INSTALL ERROR: native Windows installation is not supported; use WSL", file=sys.stderr)
        return 2
    try:
        legacy_mode = os.environ.get("ARI_MODE")
        if legacy_mode not in {None, "", "copy"}:
            raise AriInstallError(
                "ARI_MODE symlink installation is unsupported; ARI installs physical copy-mode payloads only"
            )
        args = _parser().parse_args(argv)
        command = "update" if args.apply and args.command == "status" else args.command
        if args.receipt and command != "status":
            raise AriInstallError("--receipt/ARI_UPDATE_RECEIPT is valid only for status")
        helper_skill_dir = Path(os.path.abspath(__file__)).parent.parent
        self_skill_dir = helper_skill_dir if (helper_skill_dir / METADATA_NAME).is_file() else None
        destinations = resolve_destinations(
            targets=args.targets,
            scope=args.scope,
            project=args.project,
            destination=args.dest,
            self_skill_dir=self_skill_dir,
            command=command,
        )
        if command == "status":
            return command_status(
                destinations,
                offline=args.offline,
                trusted_source=args.source,
                trusted_ref=args.ref,
                receipt_path=Path(args.receipt) if args.receipt else None,
                force=args.force,
            )
        if command in {"install", "update"}:
            return command_install_or_update(
                command,
                destinations,
                source_option=args.source,
                ref_option=args.ref,
                commit_option=args.commit,
                scope=args.scope,
                project=args.project,
                force=args.force,
                dry_run=args.dry_run,
            )
        return command_uninstall(destinations, force=args.force, dry_run=args.dry_run)
    except (AriInstallError, OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"ARI_INSTALL ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
