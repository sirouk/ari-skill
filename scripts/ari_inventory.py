#!/usr/bin/env python3
"""Deterministic, content-redacted filesystem inventory for ARI.

This module is deliberately standard-library-only.  It scans the declared
filesystem scope without following symlinks and stores metadata plus SHA-256
digests, never file contents.  Git, when locally available, is an annotation
source only: discovery always starts from the on-disk inventory, so ignored
and untracked files cannot disappear merely because Git does not track them.

Stable consumer contract
========================

``scan_inventory`` returns an ``ari.inventory.v1`` object.  Consumers should
key inventory units by ``items[].id`` and should regard ``items[].path`` as a
POSIX-style path relative to ``root``.  Every regular file has a ``sha256``
member (null when it could not be read), and every anomaly is represented in
``issues`` rather than silently skipped.  ``diff_inventories`` returns an
``ari.inventory-diff.v1`` object whose boolean ``stale`` is the supported
staleness signal used by :mod:`ari_run`.

No field in either schema contains captured project file contents.
"""

from __future__ import annotations

import argparse
import datetime as _datetime
import errno as _errno
import fnmatch
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Mapping, MutableMapping, Sequence


INVENTORY_SCHEMA = "ari.inventory.v1"
INVENTORY_DIFF_SCHEMA = "ari.inventory-diff.v1"
TOOL_VERSION = "1.0.0"
_CHUNK_SIZE = 1024 * 1024


def utc_now() -> str:
    """Return an unambiguous UTC timestamp suitable for custody metadata."""

    return (
        _datetime.datetime.now(_datetime.timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def canonical_json_bytes(value: Any, *, pretty: bool = True) -> bytes:
    """Serialize JSON in the stable representation shared by ARI scripts."""

    if pretty:
        rendered = json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True)
    else:
        rendered = json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )
    return (rendered + "\n").encode("utf-8")


def sha256_json(value: Any) -> str:
    """Hash a JSON value independently of presentation whitespace."""

    payload = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def atomic_write_json(path: os.PathLike[str] | str, value: Mapping[str, Any]) -> None:
    """Write a mode-0600 JSON artifact atomically on its destination filesystem."""

    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", suffix=".tmp", dir=str(destination.parent)
    )
    temporary = Path(temporary_name)
    try:
        try:
            os.fchmod(descriptor, 0o600)
        except OSError:
            pass
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(canonical_json_bytes(value))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
        try:
            os.chmod(destination, 0o600)
        except OSError:
            pass
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _normalise_relative(raw: str) -> str:
    # Preserve legal POSIX filename bytes represented by Python strings,
    # including leading/trailing whitespace and literal backslashes.  Native
    # Windows is not an ARI target, but normalise its platform separator when
    # this helper is exercised there.
    text = raw if os.sep == "/" else raw.replace(os.sep, "/")
    if text in {"", ".", "./"}:
        return "."
    candidate = PurePosixPath(text)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise ValueError(f"scope path must stay below the project root: {raw!r}")
    # ``PurePosixPath`` already removes a leading ``./`` component.  Do not
    # use ``str.lstrip("./")`` here: that also strips meaningful leading dots
    # from names such as ``.github`` and ``.env``, silently changing scope and
    # VCS annotation paths.
    normalised = candidate.as_posix()
    return normalised or "."


def _default_state_candidate() -> Path:
    explicit = os.environ.get("ARI_STATE_HOME")
    if explicit:
        return Path(explicit).expanduser().resolve(strict=False)
    xdg = os.environ.get("XDG_STATE_HOME")
    if xdg:
        return (Path(xdg).expanduser() / "ari").resolve(strict=False)
    try:
        home = Path.home()
    except RuntimeError:
        home = None
    if home is not None and str(home):
        return (home / ".local" / "state" / "ari").resolve(strict=False)
    uid = getattr(os, "getuid", lambda: "user")()
    return (Path(tempfile.gettempdir()) / f"ari-{uid}-state").resolve(strict=False)


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _state_relative(root: Path, state_dir: Path) -> str | None:
    if not _is_within(state_dir, root):
        return None
    relative = state_dir.relative_to(root).as_posix()
    return relative or "."


def _path_has_prefix(path: str, prefix: str) -> bool:
    return prefix == "." or path == prefix or path.startswith(prefix + "/")


def _scope_relation(path: str, includes: Sequence[str]) -> str:
    """Return ``inside``, ``ancestor``, or ``outside`` for an include set."""

    if "." in includes:
        return "inside"
    for include in includes:
        if _path_has_prefix(path, include):
            return "inside"
        if _path_has_prefix(include, path):
            return "ancestor"
    return "outside"


def _matches_exclude(path: str, globs: Sequence[str]) -> str | None:
    for pattern in globs:
        if fnmatch.fnmatchcase(path, pattern):
            return pattern
        try:
            if PurePosixPath(path).match(pattern):
                return pattern
        except (TypeError, ValueError):
            # Patterns were validated as strings, but PurePath has stricter
            # rules on a few Python releases.  fnmatch remains the contract.
            pass
    return None


def _item_id(path: str) -> str:
    return "ARI-U-" + hashlib.sha256(path.encode("utf-8", "surrogatepass")).hexdigest()[:20]


def _record_id(prefix: str, *parts: str) -> str:
    payload = "\0".join(parts).encode("utf-8", "surrogatepass")
    return prefix + hashlib.sha256(payload).hexdigest()[:20]


def _mode_string(mode: int) -> str:
    return f"{stat.S_IMODE(mode):04o}"


def _stat_kind(mode: int) -> str:
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISDIR(mode):
        return "directory"
    if stat.S_ISLNK(mode):
        return "symlink"
    if stat.S_ISFIFO(mode):
        return "fifo"
    if stat.S_ISSOCK(mode):
        return "socket"
    if stat.S_ISCHR(mode):
        return "character_device"
    if stat.S_ISBLK(mode):
        return "block_device"
    return "special"


_SOURCE_EXTENSIONS = {
    ".asm", ".c", ".cc", ".clj", ".cljs", ".coffee", ".cpp", ".cs",
    ".cu", ".dart", ".erl", ".ex", ".exs", ".f", ".f90", ".fs",
    ".fsx", ".go", ".groovy", ".h", ".hpp", ".hs", ".java", ".jl",
    ".js", ".jsx", ".kt", ".kts", ".lua", ".m", ".mm", ".nim",
    ".php", ".pl", ".pm", ".proto", ".py", ".r", ".rb", ".rs",
    ".scala", ".scm", ".sh", ".sol", ".sql", ".swift", ".tcl",
    ".ts", ".tsx", ".vb", ".vue", ".zig",
}
_DOC_EXTENSIONS = {".md", ".mdx", ".rst", ".adoc", ".txt"}
_CONFIG_EXTENSIONS = {".cfg", ".conf", ".ini", ".json", ".toml", ".xml", ".yaml", ".yml"}
_DATA_EXTENSIONS = {".arrow", ".avro", ".csv", ".jsonl", ".ndjson", ".parquet", ".tsv"}
_ASSET_EXTENSIONS = {
    ".bmp", ".eot", ".gif", ".ico", ".jpeg", ".jpg", ".mp3", ".mp4",
    ".ogg", ".otf", ".pdf", ".png", ".svg", ".ttf", ".wav", ".webm",
    ".webp", ".woff", ".woff2",
}
_DEPENDENCY_NAMES = {
    "cargo.lock", "cargo.toml", "composer.json", "composer.lock", "gemfile",
    "gemfile.lock", "go.mod", "go.sum", "mix.exs", "mix.lock", "package-lock.json",
    "package.json", "packages.lock.json", "pipfile", "pipfile.lock", "poetry.lock",
    "pom.xml", "pnpm-lock.yaml", "pyproject.toml", "requirements.txt", "setup.cfg",
    "setup.py", "uv.lock", "yarn.lock",
}
_BUILD_NAMES = {
    "build.gradle", "build.gradle.kts", "build.sbt", "cmakelists.txt", "dockerfile",
    "justfile", "makefile", "meson.build", "rakefile", "taskfile.yml",
}


def classify_surface_roles(path: str, kind: str = "file") -> list[str]:
    """Return conservative, path-only surface hints.

    These roles are routing hints, never behavioral claims.  The inventory
    labels their basis as ``path_heuristic_non_authoritative`` so a scanner
    cannot mistake a filename such as ``auth.py`` for proof of authentication.
    """

    if kind == "directory":
        return ["directory"]
    if kind == "symlink":
        return ["symlink"]
    if kind != "file":
        return ["opaque_special"]

    lowered = path.casefold()
    parts = tuple(part.casefold() for part in PurePosixPath(path).parts)
    name = parts[-1] if parts else lowered
    suffix = PurePosixPath(name).suffix.casefold()
    roles: set[str] = set()

    if suffix in _SOURCE_EXTENSIONS:
        roles.add("source")
    if suffix in _DOC_EXTENSIONS or name.startswith("readme") or name.startswith("changelog") or name.startswith("license"):
        roles.add("documentation")
    if suffix in _CONFIG_EXTENSIONS or name.startswith(".env") or name in {".editorconfig", ".gitignore", ".gitattributes"}:
        roles.add("configuration")
    if suffix in _DATA_EXTENSIONS:
        roles.add("data")
    if suffix in _ASSET_EXTENSIONS:
        roles.add("asset")
    if name in _DEPENDENCY_NAMES or name.endswith(".lock"):
        roles.add("dependency_manifest")
    if name in _BUILD_NAMES or name.startswith("dockerfile"):
        roles.add("build")

    if any(part in {"test", "tests", "spec", "specs", "__tests__"} for part in parts) or re.search(
        r"(^|[._-])(test|spec)([._-]|$)", name
    ):
        roles.add("test")
    if parts[:2] == (".github", "workflows") or name in {".gitlab-ci.yml", "azure-pipelines.yml", "jenkinsfile"}:
        roles.add("ci")
    if any(part in {"deploy", "deployment", "helm", "k8s", "kubernetes", "terraform", "pulumi"} for part in parts) or suffix in {".tf", ".tfvars"}:
        roles.add("deployment")
    if any(part in {"migrations", "migration"} for part in parts):
        roles.add("migration")
    if any(part in {"schema", "schemas"} for part in parts) or suffix in {".graphql", ".gql", ".proto"}:
        roles.add("schema")
    if any(part in {"scripts", "script", "tools", "bin"} for part in parts):
        roles.add("automation")
    if any(part in {"vendor", "vendors", "third_party", "third-party", "node_modules"} for part in parts):
        roles.add("vendored")
    if any(part in {"dist", "build", "generated", "gen", "target", "coverage"} for part in parts):
        roles.add("generated_candidate")

    return sorted(roles) if roles else ["unclassified"]


def _safe_error(exc: BaseException) -> dict[str, Any]:
    """Return bounded error metadata without leaking paths or file content."""

    result: dict[str, Any] = {"type": type(exc).__name__}
    number = getattr(exc, "errno", None)
    if isinstance(number, int):
        result["errno"] = number
        result["code"] = _errno.errorcode.get(number, "UNKNOWN")
    return result


def _new_issue(path: str, operation: str, status: str, exc: BaseException | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {
        "id": _record_id("ARI-I-", path, operation, status),
        "operation": operation,
        "path": path,
        "status": status,
    }
    if exc is not None:
        result["error"] = _safe_error(exc)
    return result


def _stat_identity(value: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        int(value.st_dev),
        int(value.st_ino),
        int(value.st_mode),
        int(value.st_size),
        int(getattr(value, "st_mtime_ns", int(value.st_mtime * 1_000_000_000))),
    )


def _hash_regular_file(path: Path, before: os.stat_result) -> tuple[str | None, int, str, BaseException | None]:
    """Hash one regular file with no-follow and two-sided stat checks."""

    flags = os.O_RDONLY
    flags |= getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(path, flags)
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or _stat_identity(opened) != _stat_identity(before):
            return None, 0, "changed_during_scan", None
        digest = hashlib.sha256()
        byte_count = 0
        while True:
            chunk = os.read(descriptor, _CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            byte_count += len(chunk)
        after = os.fstat(descriptor)
        try:
            final_path_stat = os.lstat(path)
        except OSError:
            final_path_stat = None
        if (
            _stat_identity(after) != _stat_identity(opened)
            or final_path_stat is None
            or _stat_identity(final_path_stat) != _stat_identity(opened)
            or byte_count != opened.st_size
        ):
            return digest.hexdigest(), byte_count, "changed_during_scan", None
        return digest.hexdigest(), byte_count, "ok", None
    except OSError as exc:
        return None, 0, "unreadable", exc
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass


def _symlink_metadata(link_path: Path, project_root: Path) -> tuple[dict[str, Any], BaseException | None]:
    """Read a link value without opening/traversing its target.

    The target relation is lexical.  This makes escapes auditable while
    preserving the scanner's strict no-follow contract; graph cycles among
    inventoried links are added in a separate metadata-only pass.
    """

    try:
        target = os.readlink(link_path)
    except OSError as exc:
        return {}, exc
    if os.path.isabs(target):
        lexical = Path(os.path.normpath(target))
    else:
        lexical = Path(os.path.normpath(os.path.join(str(link_path.parent), target)))
    try:
        relative = lexical.relative_to(project_root).as_posix()
    except ValueError:
        relation = "lexically_outside_project_root"
        inventory_target = None
    else:
        relation = "lexically_inside_project_root"
        inventory_target = relative or "."
    return {
        "link_target": target,
        "target_inventory_path": inventory_target,
        "target_relation": relation,
    }, None


def _annotate_symlink_graph(items: Sequence[MutableMapping[str, Any]]) -> None:
    """Detect cycles using captured link text only; never dereference a link."""

    by_path = {str(item["path"]): item for item in items}
    graph = {
        path: str(item["target_inventory_path"])
        for path, item in by_path.items()
        if item.get("kind") == "symlink"
        and isinstance(item.get("target_inventory_path"), str)
        and item.get("target_inventory_path") in by_path
        and by_path[str(item["target_inventory_path"])].get("kind") == "symlink"
    }
    cycle_nodes: set[str] = set()
    for origin in sorted(graph):
        order: list[str] = []
        positions: dict[str, int] = {}
        cursor = origin
        while cursor in graph:
            if cursor in positions:
                cycle_nodes.update(order[positions[cursor] :])
                break
            positions[cursor] = len(order)
            order.append(cursor)
            cursor = graph[cursor]
    inventory_paths = set(by_path)
    for path, item in by_path.items():
        if item.get("kind") != "symlink":
            continue
        item["cycle_status"] = (
            "detected_in_inventory_symlink_graph"
            if path in cycle_nodes
            else "none_detected_without_dereference"
        )
        target_path = item.get("target_inventory_path")
        if isinstance(target_path, str):
            item["target_inventory_status"] = (
                "present" if target_path in inventory_paths else "not_in_inventory"
            )


def _git_command(root: Path, arguments: Sequence[str], *, timeout: float = 8.0) -> tuple[str, bytes]:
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
            check=False,
            timeout=timeout,
            env=environment,
        )
    except FileNotFoundError:
        return "git_unavailable", b""
    except subprocess.TimeoutExpired:
        return "timeout", b""
    except OSError:
        return "error", b""
    if completed.returncode != 0:
        return "not_repository" if completed.returncode == 128 else "error", b""
    return "ok", completed.stdout


def _decode_nul_paths(data: bytes) -> set[str]:
    result: set[str] = set()
    for raw in data.split(b"\0"):
        if not raw:
            continue
        text = os.fsdecode(raw).replace(os.sep, "/")
        try:
            result.add(_normalise_relative(text))
        except ValueError:
            # A Git path outside the inventory root is not a discovery unit.
            continue
    return result


def _annotate_vcs(root: Path, items: list[MutableMapping[str, Any]]) -> dict[str, Any]:
    """Classify only paths already discovered by the filesystem inventory."""

    state, top = _git_command(root, ["rev-parse", "--show-toplevel"])
    if state != "ok":
        for item in items:
            if item.get("kind") in {"file", "symlink"}:
                item["vcs_status"] = "not_available"
        return {
            "basis": "filesystem_inventory_then_optional_git_annotation",
            "status": state,
        }

    commands = {
        "tracked": ["ls-files", "-z", "--cached", "--"],
        "untracked": ["ls-files", "-z", "--others", "--exclude-standard", "--"],
        "ignored": ["ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--"],
    }
    sets: dict[str, set[str]] = {}
    command_status: dict[str, str] = {}
    for label, command in commands.items():
        command_state, payload = _git_command(root, command)
        command_status[label] = command_state
        sets[label] = _decode_nul_paths(payload) if command_state == "ok" else set()

    for item in items:
        if item.get("kind") not in {"file", "symlink"}:
            continue
        relative = str(item["path"])
        if relative in sets["tracked"]:
            item["vcs_status"] = "tracked"
        elif relative in sets["ignored"]:
            item["vcs_status"] = "ignored"
        elif relative in sets["untracked"]:
            item["vcs_status"] = "untracked"
        else:
            item["vcs_status"] = "unclassified"

    try:
        repository_root = Path(os.fsdecode(top).strip()).resolve(strict=False)
        relation = "scope_root" if repository_root == root else "ancestor_repository"
    except (OSError, ValueError):
        relation = "repository"
    return {
        "basis": "filesystem_inventory_then_optional_git_annotation",
        "command_status": command_status,
        "repository_relation": relation,
        "status": "repository",
    }


def _summary(items: Sequence[Mapping[str, Any]], omissions: Sequence[Mapping[str, Any]], issues: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    kind_counts: dict[str, int] = {}
    status_counts: dict[str, int] = {}
    role_counts: dict[str, int] = {}
    vcs_counts: dict[str, int] = {}
    bytes_total = 0
    hashed = 0
    for item in items:
        kind = str(item.get("kind", "unknown"))
        status_value = str(item.get("status", "unknown"))
        kind_counts[kind] = kind_counts.get(kind, 0) + 1
        status_counts[status_value] = status_counts.get(status_value, 0) + 1
        for role in item.get("surface_roles", []):
            role_counts[str(role)] = role_counts.get(str(role), 0) + 1
        vcs = item.get("vcs_status")
        if isinstance(vcs, str):
            vcs_counts[vcs] = vcs_counts.get(vcs, 0) + 1
        if kind == "file":
            bytes_total += int(item.get("size", 0) or 0)
            if isinstance(item.get("sha256"), str):
                hashed += 1
    return {
        "hashed_file_count": hashed,
        "issue_count": len(issues),
        "item_count": len(items),
        "kind_counts": dict(sorted(kind_counts.items())),
        "omission_count": len(omissions),
        "role_counts": dict(sorted(role_counts.items())),
        "status_counts": dict(sorted(status_counts.items())),
        "total_regular_file_bytes": bytes_total,
        "vcs_counts": dict(sorted(vcs_counts.items())),
    }


def scan_inventory(
    root: os.PathLike[str] | str,
    *,
    include_paths: Sequence[str] | None = None,
    exclude_globs: Sequence[str] | None = None,
    state_dir: os.PathLike[str] | str | None = None,
    classify_vcs: bool = True,
    captured_at: str | None = None,
) -> dict[str, Any]:
    """Scan *root* and return a complete ``ari.inventory.v1`` document.

    ``include_paths`` are relative roots.  Traversal records a bounded omission
    at every pruned branch.  The ``.git`` name is always omitted at any depth;
    an ARI state directory inside the project is also omitted.  Symlinks are
    inventoried as symlinks and are never dereferenced.
    """

    project_root = Path(root).expanduser().resolve(strict=True)
    if not project_root.is_dir():
        raise ValueError(f"inventory root is not a directory: {project_root}")
    includes = sorted({_normalise_relative(value) for value in (include_paths or ["."])})
    excludes = sorted({str(value) for value in (exclude_globs or []) if str(value)})
    if not includes:
        includes = ["."]
    resolved_state = (
        Path(state_dir).expanduser().resolve(strict=False)
        if state_dir is not None
        else _default_state_candidate()
    )
    internal_state = _state_relative(project_root, resolved_state)

    policies: list[dict[str, Any]] = [
        {
            "id": "default-git-metadata",
            "kind": "path_component",
            "reason": "VCS control metadata is recorded separately, not hashed as project content",
            "selector": ".git",
        },
        {
            "applies_inside_root": internal_state is not None,
            "id": "default-ari-state",
            "kind": "path_prefix",
            "reason": "ARI custody state must not become evidence about the subject project",
            "selector": internal_state if internal_state is not None else str(resolved_state),
        },
    ]
    for index, pattern in enumerate(excludes, 1):
        policies.append(
            {
                "id": f"operator-exclude-{index}",
                "kind": "glob",
                "reason": "operator-declared scope exclusion",
                "selector": pattern,
            }
        )
    if includes != ["."]:
        policies.append(
            {
                "id": "operator-include-scope",
                "kind": "include_roots",
                "reason": "paths outside the declared include roots are out of scope",
                "selector": includes,
            }
        )

    items: list[MutableMapping[str, Any]] = []
    omissions: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []

    def omit(relative: str, policy_id: str, reason: str, kind: str = "unknown") -> None:
        omissions.append(
            {
                "id": _record_id("ARI-O-", relative, policy_id),
                "kind": kind,
                "path": relative,
                "policy_id": policy_id,
                "reason": reason,
            }
        )

    def visit_directory(absolute: Path, relative_directory: str) -> None:
        try:
            entries = list(os.scandir(absolute))
        except OSError as exc:
            issue_path = relative_directory if relative_directory != "." else "."
            issues.append(_new_issue(issue_path, "scandir", "unreadable", exc))
            for existing in items:
                if existing.get("path") == issue_path and existing.get("kind") == "directory":
                    existing["status"] = "unreadable"
                    break
            return
        entries.sort(key=lambda entry: os.fsencode(entry.name))
        for entry in entries:
            relative = entry.name if relative_directory == "." else f"{relative_directory}/{entry.name}"
            relative = relative.replace(os.sep, "/")

            if ".git" in PurePosixPath(relative).parts:
                omit(relative, "default-git-metadata", "default .git metadata omission")
                continue
            if internal_state is not None and _path_has_prefix(relative, internal_state):
                omit(relative, "default-ari-state", "ARI state directory omission")
                continue
            pattern = _matches_exclude(relative, excludes)
            if pattern is not None:
                policy_index = excludes.index(pattern) + 1
                omit(relative, f"operator-exclude-{policy_index}", "operator-declared glob exclusion")
                continue
            relation = _scope_relation(relative, includes)
            if relation == "outside":
                omit(relative, "operator-include-scope", "outside declared include roots")
                continue

            try:
                metadata = entry.stat(follow_symlinks=False)
            except OSError as exc:
                placeholder: MutableMapping[str, Any] = {
                    "id": _item_id(relative),
                    "kind": "unknown",
                    "path": relative,
                    "status": "unreadable_metadata",
                    "surface_roles": ["unclassified"],
                }
                items.append(placeholder)
                issues.append(_new_issue(relative, "lstat", "unreadable", exc))
                continue

            kind = _stat_kind(metadata.st_mode)
            # An ancestor is traversed to reach an included root, but is not
            # itself part of the declared inventory universe.
            if relation == "ancestor":
                if kind == "directory":
                    visit_directory(Path(entry.path), relative)
                else:
                    issues.append(_new_issue(relative, "scope_traversal", "non_directory_ancestor"))
                continue

            item: MutableMapping[str, Any] = {
                "id": _item_id(relative),
                "kind": kind,
                "mode": _mode_string(metadata.st_mode),
                "mtime_ns": int(
                    getattr(metadata, "st_mtime_ns", int(metadata.st_mtime * 1_000_000_000))
                ),
                "path": relative,
                "status": "ok",
                "surface_roles": classify_surface_roles(relative, kind),
            }
            if kind != "directory":
                item["size"] = int(metadata.st_size)
            items.append(item)

            if kind == "directory":
                visit_directory(Path(entry.path), relative)
            elif kind == "file":
                digest, byte_count, hash_status, hash_error = _hash_regular_file(Path(entry.path), metadata)
                item["bytes_hashed"] = byte_count
                item["sha256"] = digest
                item["status"] = hash_status
                if hash_status != "ok":
                    issues.append(
                        _new_issue(
                            relative,
                            "hash",
                            hash_status,
                            hash_error,
                        )
                    )
            elif kind == "symlink":
                link_metadata, link_error = _symlink_metadata(Path(entry.path), project_root)
                item.update(link_metadata)
                if link_error is None:
                    item["status"] = "not_followed"
                else:
                    item["status"] = "unreadable_link_metadata"
                    issues.append(_new_issue(relative, "readlink", "unreadable", link_error))
            else:
                item["status"] = "metadata_only"

    visit_directory(project_root, ".")
    items.sort(key=lambda value: str(value["path"]))
    _annotate_symlink_graph(items)
    omissions.sort(key=lambda value: (str(value["path"]), str(value["policy_id"])))
    issues.sort(key=lambda value: (str(value["path"]), str(value["operation"]), str(value["id"])))

    vcs_classification: dict[str, Any]
    if classify_vcs:
        vcs_classification = _annotate_vcs(project_root, items)
    else:
        vcs_classification = {
            "basis": "disabled_by_operator",
            "status": "not_requested",
        }

    timestamp = captured_at or utc_now()
    scope = {
        "exclude_globs": excludes,
        "follow_symlinks": False,
        "include_paths": includes,
        "omission_policies": policies,
    }
    document: dict[str, Any] = {
        "captured_at": timestamp,
        "content_policy": {
            "file_contents_stored": False,
            "stored": "filesystem_metadata_and_sha256_only",
        },
        "generated_by": {"name": "ari_inventory", "version": TOOL_VERSION},
        "inventory_id": "",
        "issues": issues,
        "items": items,
        "omissions": omissions,
        "root": str(project_root),
        "schema": INVENTORY_SCHEMA,
        "scope": scope,
        "surface_role_basis": "path_heuristic_non_authoritative",
        "summary": _summary(items, omissions, issues),
        "universe_id": "",
        "vcs_classification": vcs_classification,
    }
    identity_basis = {
        key: value
        for key, value in document.items()
        if key not in {"captured_at", "inventory_id", "generated_by"}
    }
    document["inventory_id"] = "ARI-INV-" + sha256_json(identity_basis)[:24]
    document["universe_id"] = "ARI-U-" + sha256_json(identity_basis)[:24]
    return document


def _item_comparable(item: Mapping[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in item.items()
        if key not in {"id", "path"}
    }


def diff_inventories(before: Mapping[str, Any], after: Mapping[str, Any]) -> dict[str, Any]:
    """Return a stable, content-redacted differential between two inventories."""

    if before.get("schema") != INVENTORY_SCHEMA or after.get("schema") != INVENTORY_SCHEMA:
        raise ValueError(f"both documents must use schema {INVENTORY_SCHEMA}")
    before_items = {
        str(item["path"]): item
        for item in before.get("items", [])
        if isinstance(item, Mapping) and isinstance(item.get("path"), str)
    }
    after_items = {
        str(item["path"]): item
        for item in after.get("items", [])
        if isinstance(item, Mapping) and isinstance(item.get("path"), str)
    }
    added = sorted(set(after_items) - set(before_items))
    removed = sorted(set(before_items) - set(after_items))
    changed: list[dict[str, Any]] = []
    for path in sorted(set(before_items) & set(after_items)):
        left = _item_comparable(before_items[path])
        right = _item_comparable(after_items[path])
        fields = sorted(key for key in set(left) | set(right) if left.get(key) != right.get(key))
        if fields:
            changed.append(
                {
                    "after": {field: right.get(field) for field in fields},
                    "before": {field: left.get(field) for field in fields},
                    "fields": fields,
                    "path": path,
                }
            )

    before_issue_ids = {
        str(value.get("id")) for value in before.get("issues", []) if isinstance(value, Mapping)
    }
    after_issue_ids = {
        str(value.get("id")) for value in after.get("issues", []) if isinstance(value, Mapping)
    }
    scope_changed = before.get("scope") != after.get("scope") or before.get("root") != after.get("root")
    omissions_changed = before.get("omissions") != after.get("omissions")
    stale = bool(
        added
        or removed
        or changed
        or scope_changed
        or omissions_changed
        or before_issue_ids != after_issue_ids
    )
    return {
        "added": added,
        "changed": changed,
        "from": {
            "captured_at": before.get("captured_at"),
            "inventory_id": before.get("inventory_id"),
        },
        "issue_ids_added": sorted(after_issue_ids - before_issue_ids),
        "issue_ids_resolved": sorted(before_issue_ids - after_issue_ids),
        "omissions_changed": omissions_changed,
        "removed": removed,
        "schema": INVENTORY_DIFF_SCHEMA,
        "scope_changed": scope_changed,
        "stale": stale,
        "summary": {
            "added": len(added),
            "changed": len(changed),
            "issues_added": len(after_issue_ids - before_issue_ids),
            "issues_resolved": len(before_issue_ids - after_issue_ids),
            "removed": len(removed),
        },
        "to": {
            "captured_at": after.get("captured_at"),
            "inventory_id": after.get("inventory_id"),
        },
    }


def load_json(path: os.PathLike[str] | str) -> dict[str, Any]:
    with Path(path).open("r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"JSON top level must be an object: {path}")
    return value


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build or compare deterministic ARI filesystem inventories without storing file contents."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    scan = subparsers.add_parser("scan", help="scan a project root")
    scan.add_argument("root", nargs="?", default=".", help="project root (default: current directory)")
    scan.add_argument("--root", dest="root_option", help="project root (named form)")
    scan.add_argument("-o", "--output", help="write JSON atomically instead of stdout")
    scan.add_argument("--include", action="append", default=[], help="relative include root; repeatable")
    scan.add_argument("--exclude", action="append", default=[], help="relative glob to omit; repeatable")
    scan.add_argument("--state-dir", help="ARI state path to omit if it is inside the project")
    scan.add_argument("--no-vcs", action="store_true", help="skip optional local Git annotations")

    difference = subparsers.add_parser("diff", help="compare two ari.inventory.v1 JSON files")
    difference.add_argument("before", help="earlier inventory JSON")
    difference.add_argument("after", help="later inventory JSON")
    difference.add_argument("-o", "--output", help="write JSON atomically instead of stdout")
    difference.add_argument(
        "--fail-on-change",
        action="store_true",
        help="return exit status 3 when the inventories differ",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "scan":
            result = scan_inventory(
                args.root_option or args.root,
                include_paths=args.include or None,
                exclude_globs=args.exclude,
                state_dir=args.state_dir,
                classify_vcs=not args.no_vcs,
            )
        else:
            result = diff_inventories(load_json(args.before), load_json(args.after))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ARI_INVENTORY ERROR: {exc}", file=sys.stderr)
        return 2

    if args.output:
        atomic_write_json(args.output, result)
        print(str(Path(args.output).expanduser().resolve(strict=False)))
    else:
        sys.stdout.buffer.write(canonical_json_bytes(result))
    if args.command == "diff" and args.fail_on_change and result["stale"]:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
