#!/usr/bin/env python3
"""Build or check ARI's exact, deterministic payload allowlist.

The repository may contain tests, fixtures, caches, and development metadata.
Only the files named below are distributable payload.  The manifest itself is
a control document and therefore cannot contain its own digest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Sequence


SCHEMA = "ari.payload-manifest.v1"
PAYLOAD_FILES = (
    "LICENSE.txt",
    "SKILL.md",
    "agents/openai.yaml",
    "assets/CANON.template.md",
    "assets/PACKET.template.md",
    "assets/REPORT.template.md",
    "install.sh",
    "references/AUTHORING_EXAMPLE.md",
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
)


class ManifestBuildError(RuntimeError):
    """The source tree cannot safely produce the declared payload."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _payload_path(root: Path, relative: str) -> Path:
    path = root.joinpath(*relative.split("/"))
    cursor = root
    for part in relative.split("/"):
        cursor = cursor / part
        if cursor.is_symlink():
            raise ManifestBuildError(f"payload path is a symlink: {relative}")
    if not path.is_file():
        raise ManifestBuildError(f"required payload file is missing or not regular: {relative}")
    try:
        path.resolve(strict=True).relative_to(root)
    except (OSError, ValueError) as exc:
        raise ManifestBuildError(f"payload path escapes source root: {relative}") from exc
    return path


def build_manifest(root: Path) -> dict[str, object]:
    """Return the canonical manifest document for *root*."""

    root = root.expanduser().resolve(strict=True)
    files = {relative: _sha256(_payload_path(root, relative)) for relative in PAYLOAD_FILES}
    return {"schema": SCHEMA, "algorithm": "sha256", "files": files}


def canonical_bytes(document: dict[str, object]) -> bytes:
    return (json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build or verify ARI payload.manifest.json")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="ARI source root (default: parent of this script's directory)",
    )
    parser.add_argument("--output", type=Path, help="manifest output (default: ROOT/payload.manifest.json)")
    parser.add_argument("--check", action="store_true", help="fail if the existing output differs")
    parser.add_argument("--stdout", action="store_true", help="write canonical manifest bytes to stdout")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        root = args.root.expanduser().resolve(strict=True)
        output = args.output.expanduser().resolve() if args.output else root / "payload.manifest.json"
        data = canonical_bytes(build_manifest(root))
        if args.check:
            try:
                existing = output.read_bytes()
            except OSError as exc:
                raise ManifestBuildError(f"cannot read manifest for --check: {exc}") from exc
            if existing != data:
                raise ManifestBuildError(f"manifest is stale: {output}")
        elif not args.stdout:
            _atomic_write(output, data)
        if args.stdout:
            sys.stdout.buffer.write(data)
    except (ManifestBuildError, OSError, ValueError) as exc:
        print(f"ARI_MANIFEST ERROR: {exc}", file=sys.stderr)
        return 1
    if not args.stdout:
        action = "verified" if args.check else "wrote"
        print(f"ARI_MANIFEST {action}={output} files={len(PAYLOAD_FILES)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
