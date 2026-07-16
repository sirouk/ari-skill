#!/usr/bin/env python3
"""Hermetic regression tests for ari_inventory.py (no network required)."""

from __future__ import annotations

import hashlib
import json
import os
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

import ari_inventory  # noqa: E402


class InventoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="ari-inventory-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "project"
        self.root.mkdir()

    def write(self, relative: str, content: bytes | str) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        return path

    def items_by_path(self, inventory: dict) -> dict[str, dict]:
        return {item["path"]: item for item in inventory["items"]}

    def test_scan_hashes_roles_redacts_content_and_never_follows_symlink(self) -> None:
        secret = "MRI-SECRET-VALUE-DO-NOT-STORE"
        source = self.write("src/main.py", f"print({secret!r})\n")
        self.write("tests/test_main.py", "def test_x(): pass\n")
        self.write(".github/workflows/check.yml", "name: check\n")
        outside = Path(self.temporary.name) / "outside.txt"
        outside.write_text("OUTSIDE-SYMLINK-CONTENT", encoding="utf-8")
        try:
            (self.root / "external-link").symlink_to(outside)
            (self.root / "loop-a").symlink_to("loop-b")
            (self.root / "loop-b").symlink_to("loop-a")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")

        first = ari_inventory.scan_inventory(
            self.root, classify_vcs=False, captured_at="2026-01-01T00:00:00Z"
        )
        second = ari_inventory.scan_inventory(
            self.root, classify_vcs=False, captured_at="2026-01-01T00:00:00Z"
        )
        self.assertEqual(first, second)
        self.assertEqual(first["schema"], "ari.inventory.v1")
        self.assertFalse(first["content_policy"]["file_contents_stored"])
        rendered = json.dumps(first, sort_keys=True)
        self.assertNotIn(secret, rendered)
        self.assertNotIn("OUTSIDE-SYMLINK-CONTENT", rendered)

        items = self.items_by_path(first)
        self.assertEqual(
            items["src/main.py"]["sha256"], hashlib.sha256(source.read_bytes()).hexdigest()
        )
        self.assertIn("source", items["src/main.py"]["surface_roles"])
        self.assertIn("test", items["tests/test_main.py"]["surface_roles"])
        self.assertIn("ci", items[".github/workflows/check.yml"]["surface_roles"])
        self.assertEqual(items["external-link"]["kind"], "symlink")
        self.assertEqual(items["external-link"]["status"], "not_followed")
        self.assertEqual(items["external-link"]["link_target"], str(outside))
        self.assertEqual(
            items["external-link"]["target_relation"], "lexically_outside_project_root"
        )
        self.assertEqual(
            items["loop-a"]["cycle_status"], "detected_in_inventory_symlink_graph"
        )
        self.assertEqual(
            items["loop-b"]["cycle_status"], "detected_in_inventory_symlink_graph"
        )
        self.assertNotIn("sha256", items["external-link"])

    def test_default_and_operator_omissions_are_explicit(self) -> None:
        self.write("src/keep.py", "x = 1\n")
        self.write("docs/out.md", "outside include\n")
        self.write("build/drop.tmp", "excluded\n")
        self.write(".git/config", "not a real repo\n")
        state = self.root / ".ari-private"
        (state / "runs").mkdir(parents=True)
        (state / "runs" / "secret.json").write_text("{}", encoding="utf-8")

        inventory = ari_inventory.scan_inventory(
            self.root,
            include_paths=["src"],
            exclude_globs=["*.tmp"],
            state_dir=state,
            classify_vcs=False,
        )
        paths = set(self.items_by_path(inventory))
        self.assertEqual(paths, {"src", "src/keep.py"})
        omissions = {(item["path"], item["policy_id"]) for item in inventory["omissions"]}
        self.assertIn((".git", "default-git-metadata"), omissions)
        self.assertIn((".ari-private", "default-ari-state"), omissions)
        self.assertIn(("docs", "operator-include-scope"), omissions)
        # The build branch is pruned by include scope before its child is seen;
        # the omission remains explicit even though its narrower glob is moot.
        self.assertIn(("build", "operator-include-scope"), omissions)
        policy_ids = {item["id"] for item in inventory["scope"]["omission_policies"]}
        self.assertIn("default-git-metadata", policy_ids)
        self.assertIn("default-ari-state", policy_ids)
        self.assertIn("operator-exclude-1", policy_ids)

    def test_dot_prefixed_scope_paths_keep_their_exact_names(self) -> None:
        self.write(".github/workflows/check.yml", "name: check\n")
        self.write("github/not-the-same.yml", "name: decoy\n")

        inventory = ari_inventory.scan_inventory(
            self.root,
            include_paths=[".github"],
            classify_vcs=False,
        )

        self.assertEqual(
            set(self.items_by_path(inventory)),
            {".github", ".github/workflows", ".github/workflows/check.yml"},
        )
        self.assertEqual(inventory["scope"]["include_paths"], [".github"])

        self.write(" spaced /exact.txt", "exact\n")
        spaced = ari_inventory.scan_inventory(
            self.root,
            include_paths=[" spaced "],
            classify_vcs=False,
        )
        self.assertEqual(
            set(self.items_by_path(spaced)),
            {" spaced ", " spaced /exact.txt"},
        )

    def test_hash_failures_and_mid_scan_drift_are_reported(self) -> None:
        self.write("unreadable.bin", b"abc")
        with mock.patch.object(
            ari_inventory,
            "_hash_regular_file",
            return_value=(None, 0, "unreadable", PermissionError(13, "denied")),
        ):
            inventory = ari_inventory.scan_inventory(self.root, classify_vcs=False)
        item = self.items_by_path(inventory)["unreadable.bin"]
        self.assertEqual(item["status"], "unreadable")
        self.assertIsNone(item["sha256"])
        issue = inventory["issues"][0]
        self.assertEqual(issue["status"], "unreadable")
        self.assertEqual(issue["error"]["code"], "EACCES")
        self.assertNotIn("message", issue["error"])

        with mock.patch.object(
            ari_inventory,
            "_hash_regular_file",
            return_value=(hashlib.sha256(b"abc").hexdigest(), 3, "changed_during_scan", None),
        ):
            drifted = ari_inventory.scan_inventory(self.root, classify_vcs=False)
        self.assertEqual(
            self.items_by_path(drifted)["unreadable.bin"]["status"], "changed_during_scan"
        )
        self.assertEqual(drifted["issues"][0]["status"], "changed_during_scan")

    def test_diff_detects_add_remove_change_and_clean_state(self) -> None:
        self.write("same.txt", "same")
        self.write("change.txt", "before")
        removed = self.write("remove.txt", "remove")
        before = ari_inventory.scan_inventory(
            self.root, classify_vcs=False, captured_at="2026-01-01T00:00:00Z"
        )
        self.write("change.txt", "after")
        removed.unlink()
        self.write("add.txt", "add")
        after = ari_inventory.scan_inventory(
            self.root, classify_vcs=False, captured_at="2026-01-01T00:00:01Z"
        )
        difference = ari_inventory.diff_inventories(before, after)
        self.assertEqual(difference["schema"], "ari.inventory-diff.v1")
        self.assertTrue(difference["stale"])
        self.assertEqual(difference["added"], ["add.txt"])
        self.assertEqual(difference["removed"], ["remove.txt"])
        self.assertEqual([entry["path"] for entry in difference["changed"]], ["change.txt"])
        self.assertFalse(ari_inventory.diff_inventories(after, after)["stale"])

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_vcs_annotation_starts_from_inventory_and_includes_ignored_untracked(self) -> None:
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        self.write(".gitignore", "ignored.txt\n")
        self.write("tracked.txt", "tracked\n")
        self.write("untracked.txt", "untracked\n")
        self.write("ignored.txt", "ignored\n")
        subprocess.run(
            ["git", "-C", str(self.root), "add", ".gitignore", "tracked.txt"], check=True
        )

        inventory = ari_inventory.scan_inventory(self.root)
        items = self.items_by_path(inventory)
        self.assertEqual(items[".gitignore"]["vcs_status"], "tracked")
        self.assertEqual(items["tracked.txt"]["vcs_status"], "tracked")
        self.assertEqual(items["untracked.txt"]["vcs_status"], "untracked")
        self.assertEqual(items["ignored.txt"]["vcs_status"], "ignored")
        self.assertNotIn(".git", items)
        self.assertTrue(
            any(value["path"] == ".git" for value in inventory["omissions"])
        )
        self.assertEqual(
            inventory["vcs_classification"]["basis"],
            "filesystem_inventory_then_optional_git_annotation",
        )

    def test_cli_scan_and_diff_are_machine_readable(self) -> None:
        self.write("a.txt", "a")
        first = Path(self.temporary.name) / "first.json"
        completed = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "ari_inventory.py"),
                "scan",
                str(self.root),
                "--no-vcs",
                "--output",
                str(first),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr.decode())
        self.assertEqual(json.loads(first.read_text())["schema"], "ari.inventory.v1")
        diff = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "ari_inventory.py"),
                "diff",
                str(first),
                str(first),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(diff.returncode, 0, diff.stderr.decode())
        self.assertFalse(json.loads(diff.stdout)["stale"])


if __name__ == "__main__":
    unittest.main()
