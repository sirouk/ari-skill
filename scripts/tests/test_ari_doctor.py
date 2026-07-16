#!/usr/bin/env python3
"""Tests for the installed-payload doctor without touching real agent homes."""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from ari_doctor import diagnose  # noqa: E402


class AriDoctorTests(unittest.TestCase):
    def test_source_payload_manifest_is_coherent(self) -> None:
        result = diagnose(ROOT)
        self.assertTrue(result["ok"], result["errors"])
        self.assertGreater(result["files_checked"], 10)

    def test_tamper_and_symlink_are_detected(self) -> None:
        manifest = json.loads((ROOT / "payload.manifest.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as raw:
            skill = Path(raw) / "ari"
            skill.mkdir()
            shutil.copy2(ROOT / "payload.manifest.json", skill / "payload.manifest.json")
            for relative in manifest["files"]:
                source = ROOT / relative
                destination = skill / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, destination)
            (skill / "SKILL.md").write_text("tampered\n", encoding="utf-8")
            result = diagnose(skill)
            self.assertFalse(result["ok"])
            self.assertTrue(
                any("digest mismatch: SKILL.md" in error for error in result["errors"]),
                result["errors"],
            )

            (skill / "SKILL.md").unlink()
            (skill / "SKILL.md").symlink_to(ROOT / "SKILL.md")
            result = diagnose(skill)
            self.assertFalse(result["ok"])
            self.assertTrue(
                any("must not be a symlink: SKILL.md" in error for error in result["errors"]),
                result["errors"],
            )

    def test_duplicate_manifest_keys_fail(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            skill = Path(raw)
            (skill / "payload.manifest.json").write_text(
                '{"schema":"ari.payload-manifest.v1","schema":"ari.payload-manifest.v1",'
                '"algorithm":"sha256","files":{}}\n',
                encoding="utf-8",
            )
            result = diagnose(skill)
            self.assertFalse(result["ok"])
            self.assertIn("duplicate JSON key", result["errors"][0])

    def test_managed_install_rejects_extra_cache_and_duplicate_skill(self) -> None:
        manifest = json.loads((ROOT / "payload.manifest.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as raw:
            skill = Path(raw) / "ari"
            for relative in manifest["files"]:
                source = ROOT.joinpath(*relative.split("/"))
                destination = skill.joinpath(*relative.split("/"))
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, destination)
            manifest["files"] = {
                relative: hashlib.sha256(skill.joinpath(*relative.split("/")).read_bytes()).hexdigest()
                for relative in manifest["files"]
            }
            (skill / "payload.manifest.json").write_text(
                json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            (skill / ".ari-install.json").write_text(
                json.dumps(
                    {
                        "schema": "ari.install.v1",
                        "skill": "ari",
                        "files": manifest["files"],
                    }
                ),
                encoding="utf-8",
            )
            duplicate = skill / "nested" / "SKILL.md"
            duplicate.parent.mkdir()
            duplicate.write_text("---\nname: shadow\ndescription: shadow\n---\n", encoding="utf-8")
            cache = skill / "scripts" / "__pycache__" / "ari_inventory.pyc"
            cache.parent.mkdir()
            cache.write_bytes(b"cache")

            result = diagnose(skill)
            self.assertFalse(result["ok"])
            self.assertTrue(
                any("exactly one root SKILL.md" in error for error in result["errors"]),
                result["errors"],
            )
            self.assertTrue(
                any("unknown files" in error and "ari_inventory.pyc" in error for error in result["errors"]),
                result["errors"],
            )


if __name__ == "__main__":
    unittest.main()
