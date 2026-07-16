from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "scripts" / "ari_update_check.py"
SPEC = importlib.util.spec_from_file_location("ari_update_check", MODULE_PATH)
assert SPEC and SPEC.loader
ARI = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = ARI
SPEC.loader.exec_module(ARI)


class UpdateCheckUnitTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="ari-update-")
        self.base = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def manifest_document(self) -> dict[str, object]:
        return json.loads((ROOT / "payload.manifest.json").read_text())

    def isolated_payload(self) -> Path:
        source = self.base / "payload-source"
        document = self.manifest_document()
        files = document["files"]
        assert isinstance(files, dict)
        # Keep this isolated fixture usable while a newly referenced payload
        # file awaits the release manifest's final regeneration.
        for relative in (
            "references/AUTHORING_EXAMPLE.md",
            "scripts/ari_derived.py",
        ):
            if (ROOT / relative).is_file():
                files.setdefault(relative, "0" * 64)
        for relative in files:
            origin = ROOT.joinpath(*str(relative).split("/"))
            target = source.joinpath(*str(relative).split("/"))
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(origin, target)
        document["files"] = {
            str(relative): hashlib.sha256(source.joinpath(*str(relative).split("/")).read_bytes()).hexdigest()
            for relative in files
        }
        (source / ARI.MANIFEST_NAME).write_bytes(
            (json.dumps(document, indent=2, sort_keys=True) + "\n").encode()
        )
        return source

    def install_direct(self, source: Path, destination_path: Path) -> ARI.Destination:
        destination = ARI.Destination(
            path=ARI._destination_path(destination_path),
            target="explicit",
            aliases=("explicit",),
            expected_root=None,
            explicit=True,
        )
        environment = {
            "HOME": str(self.base / "home"),
            "ARI_STATE_HOME": str(self.base / "state"),
            "ARI_OFFLINE": "1",
        }
        (self.base / "home").mkdir(exist_ok=True)
        with mock.patch.dict(os.environ, environment, clear=False):
            ARI.command_install_or_update(
                "install",
                [destination],
                source_option=str(source),
                ref_option="main",
                commit_option=None,
                scope="user",
                project=None,
                force=False,
                dry_run=False,
            )
        return destination

    def test_manifest_rejects_traversal_absolute_backslash_duplicate_and_bad_hash(self) -> None:
        baseline = self.manifest_document()
        cases: list[bytes] = []
        for unsafe in ("../escape", "/absolute", "bad\\windows"):
            document = json.loads(json.dumps(baseline))
            document["files"][unsafe] = "0" * 64
            cases.append(json.dumps(document).encode())
        bad_hash = json.loads(json.dumps(baseline))
        bad_hash["files"]["SKILL.md"] = "A" * 64
        cases.append(json.dumps(bad_hash).encode())
        cases.append(b'{"schema":"ari.payload-manifest.v1","schema":"duplicate","algorithm":"sha256","files":{}}')
        for data in cases:
            with self.subTest(data=data[:80]):
                with self.assertRaises(ARI.AriInstallError):
                    ARI.parse_manifest(data)

    def test_manifest_requires_complete_runtime_and_exactly_one_skill(self) -> None:
        document = self.manifest_document()
        del document["files"]["install.sh"]
        with self.assertRaisesRegex(ARI.AriInstallError, "required"):
            ARI.parse_manifest(json.dumps(document).encode())
        document = self.manifest_document()
        document["files"]["fixture/SKILL.md"] = "0" * 64
        with self.assertRaisesRegex(ARI.AriInstallError, "exactly one"):
            ARI.parse_manifest(json.dumps(document).encode())

    def test_build_manifest_is_complete_and_current(self) -> None:
        result = subprocess.run(
            ["python3", str(ROOT / "scripts" / "build_payload_manifest.py"), "--check"],
            cwd=ROOT,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which("git"), "git is required for annotated-tag resolution")
    def test_remote_annotated_tag_is_peeled_to_its_commit(self) -> None:
        repository = self.base / "tagged-repository"
        subprocess.run(["git", "init", "-q", str(repository)], check=True)
        subprocess.run(["git", "-C", str(repository), "config", "user.name", "ARI Test"], check=True)
        subprocess.run(
            ["git", "-C", str(repository), "config", "user.email", "ari@example.invalid"],
            check=True,
        )
        (repository / "payload.txt").write_text("payload", encoding="utf-8")
        subprocess.run(["git", "-C", str(repository), "add", "payload.txt"], check=True)
        subprocess.run(["git", "-C", str(repository), "commit", "-qm", "payload"], check=True)
        subprocess.run(["git", "-C", str(repository), "tag", "-a", "v1", "-m", "release"], check=True)

        resolved = ARI._resolve_remote_commit(str(repository), "v1", None)
        commit = subprocess.check_output(
            ["git", "-C", str(repository), "rev-parse", "v1^{commit}"], text=True
        ).strip()
        tag_object = subprocess.check_output(
            ["git", "-C", str(repository), "rev-parse", "v1^{tag}"], text=True
        ).strip()
        self.assertEqual(resolved, commit)
        self.assertNotEqual(resolved, tag_object)

    def test_inspection_lists_changed_missing_and_extra_protected_files(self) -> None:
        destination_path = self.base / "ari"
        manifest = self.manifest_document()
        for relative in manifest["files"]:
            source = ROOT.joinpath(*relative.split("/"))
            target = destination_path.joinpath(*relative.split("/"))
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
        shutil.copy2(ROOT / "payload.manifest.json", destination_path / "payload.manifest.json")
        metadata = {
            "schema": "ari.install.v1",
            "skill": "ari",
            "destination": str(destination_path.resolve()),
            "files": manifest["files"],
            "payload_manifest_sha256": hashlib.sha256((ROOT / "payload.manifest.json").read_bytes()).hexdigest(),
            "mode": "copy",
            "source": str(ROOT),
            "source_kind": "local",
            "ref": "main",
            "commit": "0" * 40,
        }
        (destination_path / ".ari-install.json").write_text(json.dumps(metadata))
        (destination_path / "SKILL.md").write_text("changed")
        (destination_path / "LICENSE.txt").unlink()
        (destination_path / "unexpected.secret").write_text("extra")
        destination = ARI.Destination(
            path=destination_path.resolve(), target="explicit", aliases=("explicit",), expected_root=None, explicit=True
        )
        state = ARI.inspect_destination(destination)
        self.assertEqual(state.kind, "managed")
        self.assertIn("SKILL.md", state.changed)
        self.assertIn("LICENSE.txt", state.missing)
        self.assertIn("unexpected.secret", state.extra)

    def test_inspection_rejects_symlinked_metadata_and_manifest_controls(self) -> None:
        source = self.isolated_payload()
        destination_path = self.base / "control-symlinks" / "ari"
        destination = self.install_direct(source, destination_path)

        metadata_path = destination.path / ARI.METADATA_NAME
        metadata_bytes = metadata_path.read_bytes()
        outside_metadata = self.base / "outside-metadata.json"
        outside_metadata.write_bytes(metadata_bytes)
        metadata_path.unlink()
        metadata_path.symlink_to(outside_metadata)
        metadata_state = ARI.inspect_destination(destination)
        self.assertEqual(metadata_state.kind, "unmanaged")
        self.assertIn("symlink", metadata_state.reason)

        metadata_path.unlink()
        metadata_path.write_bytes(metadata_bytes)
        manifest_path = destination.path / ARI.MANIFEST_NAME
        manifest_bytes = manifest_path.read_bytes()
        outside_manifest = self.base / "outside-manifest.json"
        outside_manifest.write_bytes(manifest_bytes)
        manifest_path.unlink()
        manifest_path.symlink_to(outside_manifest)
        manifest_state = ARI.inspect_destination(destination)
        self.assertEqual(manifest_state.kind, "managed")
        self.assertIn(ARI.MANIFEST_NAME, manifest_state.changed)
        self.assertIn("symlink", manifest_state.reason)

    def test_local_source_manifest_symlink_is_never_trusted(self) -> None:
        source = self.isolated_payload()
        manifest_path = source / ARI.MANIFEST_NAME
        outside = self.base / "outside-local-source-manifest.json"
        outside.write_bytes(manifest_path.read_bytes())
        manifest_path.unlink()
        manifest_path.symlink_to(outside)
        scratch = self.base / "scratch"
        scratch.mkdir()

        with self.assertRaises(ARI.AriInstallError):
            ARI.acquire_payload(str(source), "main", None, scratch)

        destination = ARI.Destination(
            path=self.base / "ari",
            target="explicit",
            aliases=("explicit",),
            expected_root=None,
            explicit=True,
        )
        state = ARI.InstallState(
            destination=destination,
            kind="managed",
            metadata={
                "source": str(source.resolve()),
                "source_kind": "local",
                "ref": "main",
                "commit": "0" * 40,
                "payload_manifest_sha256": "0" * 64,
                "files": {},
            },
        )
        status = ARI._status_one(state, offline=False)
        self.assertIn("LOCAL_SOURCE_DIRTY", status)
        self.assertIn("safely open", status)

    def test_status_receipt_binds_exact_local_install_and_refuses_silent_replace(self) -> None:
        source = self.isolated_payload()
        destination = self.install_direct(source, self.base / "receipt-install" / "ari")
        receipt_path = self.base / "update-preflight.json"
        output = io.StringIO()

        with redirect_stdout(output):
            result = ARI.command_status(
                [destination],
                offline=True,
                trusted_source=str(source.resolve()),
                trusted_ref="main",
                receipt_path=receipt_path,
                force=False,
            )

        self.assertEqual(result, 0)
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        self.assertEqual(receipt["schema"], ARI.STATUS_RECEIPT_SCHEMA)
        self.assertEqual(receipt["mode"], "offline")
        self.assertEqual(receipt["result"]["status"], "up_to_date")
        self.assertEqual(receipt["result"]["local_integrity_status"], "up_to_date")
        self.assertEqual(receipt["network"]["freshness"], "local-verified")
        self.assertFalse(receipt["network"]["used"])
        self.assertEqual(receipt["destination"]["path"], str(destination.path))
        self.assertEqual(
            receipt["installed"]["payload_custody_sha256"],
            ARI._destination_custody(destination.path),
        )
        self.assertEqual(receipt["trusted_request"]["source"], "local:payload-source")
        self.assertNotIn(str(source), receipt_path.read_text(encoding="utf-8"))
        self.assertIn("RECEIPT path=", output.getvalue())
        self.assertIn(hashlib.sha256(receipt_path.read_bytes()).hexdigest(), output.getvalue())

        with self.assertRaisesRegex(ARI.AriInstallError, "already exists"):
            ARI.command_status(
                [destination],
                offline=True,
                trusted_source=str(source.resolve()),
                trusted_ref="main",
                receipt_path=receipt_path,
                force=False,
            )
        with self.assertRaisesRegex(ARI.AriInstallError, "outside the ARI installation"):
            ARI.command_status(
                [destination],
                offline=True,
                trusted_source=str(source.resolve()),
                trusted_ref="main",
                receipt_path=destination.path / "preflight.json",
                force=False,
            )

    def test_offline_remote_receipt_never_claims_remote_freshness(self) -> None:
        source = self.isolated_payload()
        destination = self.install_direct(source, self.base / "remote-offline" / "ari")
        metadata_path = destination.path / ARI.METADATA_NAME
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        metadata.update(
            {
                "dirty_source": False,
                "dirty_source_state": "clean",
                "ref": ARI.DEFAULT_REF,
                "source": ARI.DEFAULT_SOURCE,
                "source_kind": "remote",
            }
        )
        metadata_path.write_text(
            json.dumps(metadata, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        receipt_path = self.base / "remote-offline-receipt.json"

        with redirect_stdout(io.StringIO()):
            ARI.command_status(
                [destination],
                offline=True,
                trusted_source=ARI.DEFAULT_SOURCE,
                trusted_ref=ARI.DEFAULT_REF,
                receipt_path=receipt_path,
                force=False,
            )

        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        self.assertEqual(receipt["result"]["status"], "not_checked")
        self.assertEqual(receipt["result"]["reason"], "REMOTE_FRESHNESS_NOT_CHECKED")
        self.assertEqual(receipt["result"]["local_integrity_status"], "up_to_date")
        self.assertEqual(receipt["network"]["freshness"], "offline-unverified")
        self.assertFalse(receipt["network"]["used"])

    def test_late_install_backup_cleanup_failure_never_triggers_partial_rollback(self) -> None:
        transaction_id = "transaction-install"
        staged: list[ARI.StagedTarget] = []
        for index in range(2):
            destination_path = self.base / f"destination-{index}"
            destination_path.mkdir()
            (destination_path / "old.txt").write_text(f"old-{index}")
            destination = ARI.Destination(
                path=destination_path,
                target="explicit",
                aliases=("explicit",),
                expected_root=None,
                explicit=True,
            )
            state = ARI.InstallState(destination=destination, kind="managed")
            stage = self.base / f"stage-{index}"
            stage.mkdir()
            (stage / ARI.STAGE_MARKER).write_text("owned")
            (stage / "new.txt").write_text(f"new-{index}")
            staged.append(ARI.StagedTarget(destination=destination, stage=stage, state=state))

        real_rmtree = shutil.rmtree
        backup_cleanup_count = 0

        def fail_second_backup(path: object, *args: object, **kwargs: object) -> None:
            nonlocal backup_cleanup_count
            candidate = Path(path)  # type: ignore[arg-type]
            if ".backup." in candidate.name:
                backup_cleanup_count += 1
                if backup_cleanup_count == 2:
                    raise OSError("injected late cleanup failure")
            real_rmtree(candidate, *args, **kwargs)

        stderr = io.StringIO()
        with mock.patch.object(ARI.shutil, "rmtree", side_effect=fail_second_backup), redirect_stderr(stderr):
            preserved = ARI._swap_staged(staged, force=False, transaction_id=transaction_id)

        self.assertEqual(backup_cleanup_count, 2)
        self.assertEqual(len(preserved), 1)
        self.assertIn("BACKUP_CLEANUP_FAILED", stderr.getvalue())
        for index, item in enumerate(staged):
            self.assertEqual((item.destination.path / "new.txt").read_text(), f"new-{index}")
            self.assertFalse((item.destination.path / "old.txt").exists())
        self.assertEqual((preserved[0] / "old.txt").read_text(), "old-1")

    def test_late_uninstall_backup_cleanup_failure_keeps_commit_and_remaining_backup(self) -> None:
        states: list[ARI.InstallState] = []
        for index in range(2):
            destination_path = self.base / f"uninstall-{index}"
            destination_path.mkdir()
            (destination_path / "old.txt").write_text(f"old-{index}")
            destination = ARI.Destination(
                path=destination_path,
                target="explicit",
                aliases=("explicit",),
                expected_root=None,
                explicit=True,
            )
            states.append(ARI.InstallState(destination=destination, kind="managed"))

        real_rmtree = shutil.rmtree
        backup_cleanup_count = 0

        def fail_second_backup(path: object, *args: object, **kwargs: object) -> None:
            nonlocal backup_cleanup_count
            candidate = Path(path)  # type: ignore[arg-type]
            if ".backup." in candidate.name:
                backup_cleanup_count += 1
                if backup_cleanup_count == 2:
                    raise OSError("injected late cleanup failure")
            real_rmtree(candidate, *args, **kwargs)

        stderr = io.StringIO()
        with mock.patch.object(ARI.shutil, "rmtree", side_effect=fail_second_backup), redirect_stderr(stderr):
            preserved = ARI._uninstall_transaction(states, force=False)

        self.assertEqual(backup_cleanup_count, 2)
        self.assertEqual(len(preserved), 1)
        self.assertIn("BACKUP_CLEANUP_FAILED", stderr.getvalue())
        self.assertTrue(all(not state.destination.path.exists() for state in states))
        self.assertEqual((preserved[0] / "old.txt").read_text(), "old-1")

    def test_stale_stage_cleanup_requires_proven_stale_ownership(self) -> None:
        parent = self.base / "destination-parent"
        parent.mkdir()
        forged = parent / ".ari-stage-forged"
        forged.mkdir()
        precious = forged / "precious.txt"
        precious.write_text("operator data", encoding="utf-8")
        (forged / ARI.STAGE_MARKER).write_text(
            json.dumps(
                {
                    "schema": ARI.STAGE_SCHEMA,
                    "skill": "ari",
                    "destination": str(parent / "ari"),
                    "transaction_id": "forged-public-value",
                    "created_at": "2000-01-01T00:00:00Z",
                }
            ),
            encoding="utf-8",
        )

        ARI._cleanup_stale_stages(parent)

        self.assertEqual(precious.read_text(encoding="utf-8"), "operator data")

    def test_update_rechecks_exact_destination_after_staging(self) -> None:
        source = self.isolated_payload()
        destination_path = self.base / "install-parent" / "ari"
        destination = self.install_direct(source, destination_path)
        (source / "SKILL.md").write_text(
            (source / "SKILL.md").read_text(encoding="utf-8") + "\n<!-- next release -->\n",
            encoding="utf-8",
        )
        manifest = json.loads((source / ARI.MANIFEST_NAME).read_text(encoding="utf-8"))
        manifest["files"]["SKILL.md"] = hashlib.sha256((source / "SKILL.md").read_bytes()).hexdigest()
        (source / ARI.MANIFEST_NAME).write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        original_stage = ARI._stage_target
        owner_edit = "owner edit during staging\n"

        def stage_then_edit(*args, **kwargs):
            staged = original_stage(*args, **kwargs)
            (destination_path / "SKILL.md").write_text(owner_edit, encoding="utf-8")
            return staged

        environment = {
            "HOME": str(self.base / "home"),
            "ARI_STATE_HOME": str(self.base / "state"),
            "ARI_OFFLINE": "1",
        }
        with mock.patch.dict(os.environ, environment, clear=False), mock.patch.object(
            ARI, "_stage_target", side_effect=stage_then_edit
        ):
            with self.assertRaisesRegex(ARI.AriInstallError, "changed after staging"):
                ARI.command_install_or_update(
                    "update",
                    [destination],
                    source_option=str(source),
                    ref_option="main",
                    commit_option=None,
                    scope="user",
                    project=None,
                    force=True,
                    dry_run=False,
                )

        self.assertEqual((destination_path / "SKILL.md").read_text(encoding="utf-8"), owner_edit)

    def test_update_detects_edit_in_final_custody_to_rename_window(self) -> None:
        source = self.isolated_payload()
        destination_path = self.base / "rename-window" / "ari"
        destination = self.install_direct(source, destination_path)
        source_skill = source / "SKILL.md"
        source_skill.write_text(
            source_skill.read_text(encoding="utf-8") + "\n<!-- next trusted release -->\n",
            encoding="utf-8",
        )
        source_manifest_path = source / ARI.MANIFEST_NAME
        source_manifest = json.loads(source_manifest_path.read_text(encoding="utf-8"))
        source_manifest["files"]["SKILL.md"] = hashlib.sha256(source_skill.read_bytes()).hexdigest()
        source_manifest_path.write_text(
            json.dumps(source_manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        installed_skill = destination.path / "SKILL.md"
        owner_edit = installed_skill.read_text(encoding="utf-8") + "\n<!-- final-window owner edit -->\n"
        real_replace = ARI.os.replace
        injected = False

        def edit_then_replace(source_name, destination_name, *args, **kwargs):
            nonlocal injected
            if (
                not injected
                and source_name == destination.path.name
                and ".backup." in str(destination_name)
            ):
                injected = True
                installed_skill.write_text(owner_edit, encoding="utf-8")
            return real_replace(source_name, destination_name, *args, **kwargs)

        environment = {
            "HOME": str(self.base / "home"),
            "ARI_STATE_HOME": str(self.base / "state"),
            "ARI_OFFLINE": "1",
        }
        with mock.patch.dict(os.environ, environment, clear=False), mock.patch.object(
            ARI.os, "replace", side_effect=edit_then_replace
        ):
            with self.assertRaisesRegex(ARI.AriInstallError, "changed during replacement swap"):
                ARI.command_install_or_update(
                    "update",
                    [destination],
                    source_option=str(source),
                    ref_option="main",
                    commit_option=None,
                    scope="user",
                    project=None,
                    force=False,
                    dry_run=False,
                )

        self.assertTrue(injected)
        self.assertEqual(installed_skill.read_text(encoding="utf-8"), owner_edit)

    def test_install_rejects_destination_parent_identity_change(self) -> None:
        source = self.isolated_payload()
        parent = self.base / "redirectable-parent"
        parent.mkdir()
        displaced = self.base / "redirectable-parent-displaced"
        attacker = self.base / "attacker-target"
        attacker.mkdir()
        destination = ARI.Destination(
            path=parent / "ari",
            target="explicit",
            aliases=("explicit",),
            expected_root=None,
            explicit=True,
        )
        original_stage = ARI._stage_target

        def stage_then_redirect(*args, **kwargs):
            staged = original_stage(*args, **kwargs)
            parent.rename(displaced)
            parent.symlink_to(attacker, target_is_directory=True)
            return staged

        environment = {
            "HOME": str(self.base / "home"),
            "ARI_STATE_HOME": str(self.base / "state"),
            "ARI_OFFLINE": "1",
        }
        (self.base / "home").mkdir(exist_ok=True)
        with mock.patch.dict(os.environ, environment, clear=False), mock.patch.object(
            ARI, "_stage_target", side_effect=stage_then_redirect
        ):
            with self.assertRaisesRegex(ARI.AriInstallError, "parent"):
                ARI.command_install_or_update(
                    "install",
                    [destination],
                    source_option=str(source),
                    ref_option="main",
                    commit_option=None,
                    scope="user",
                    project=None,
                    force=False,
                    dry_run=False,
                )

        self.assertFalse((attacker / "ari").exists())
        self.assertFalse((displaced / "ari").exists())

    def test_uninstall_rejects_destination_parent_identity_change(self) -> None:
        source = self.isolated_payload()
        parent = self.base / "uninstall-parent"
        destination = self.install_direct(source, parent / "ari")
        displaced = self.base / "uninstall-parent-displaced"
        attacker = self.base / "uninstall-attacker"
        attacker.mkdir()

        @contextmanager
        def redirecting_lock(*, dry_run: bool):
            self.assertFalse(dry_run)
            parent.rename(displaced)
            parent.symlink_to(attacker, target_is_directory=True)
            yield

        with mock.patch.object(ARI, "_transaction_lock", side_effect=redirecting_lock):
            with self.assertRaisesRegex(ARI.AriInstallError, "parent"):
                ARI.command_uninstall([destination], force=False, dry_run=False)

        self.assertTrue((displaced / "ari" / "SKILL.md").is_file())
        self.assertFalse((attacker / "ari").exists())

    def test_uninstall_rechecks_exact_destination_custody(self) -> None:
        source = self.isolated_payload()
        destination = self.install_direct(source, self.base / "uninstall-custody" / "ari")
        skill_path = destination.path / "SKILL.md"
        owner_edit = skill_path.read_text(encoding="utf-8") + "\n<!-- coordinated owner edit -->\n"

        @contextmanager
        def mutating_lock(*, dry_run: bool):
            self.assertFalse(dry_run)
            skill_path.write_text(owner_edit, encoding="utf-8")
            manifest_path = destination.path / ARI.MANIFEST_NAME
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["files"]["SKILL.md"] = hashlib.sha256(skill_path.read_bytes()).hexdigest()
            manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
            manifest_path.write_bytes(manifest_bytes)
            metadata_path = destination.path / ARI.METADATA_NAME
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            metadata["files"] = manifest["files"]
            metadata["payload_manifest_sha256"] = hashlib.sha256(manifest_bytes).hexdigest()
            metadata_path.write_text(
                json.dumps(metadata, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            yield

        with mock.patch.object(ARI, "_transaction_lock", side_effect=mutating_lock):
            with self.assertRaisesRegex(ARI.AriInstallError, "changed during uninstall preflight"):
                ARI.command_uninstall([destination], force=False, dry_run=False)

        self.assertEqual(skill_path.read_text(encoding="utf-8"), owner_edit)

    def test_status_trusted_authority_blocks_tampered_metadata_network_redirect(self) -> None:
        destination = ARI.Destination(
            path=self.base / "ari",
            target="explicit",
            aliases=("explicit",),
            expected_root=None,
            explicit=True,
        )
        state = ARI.InstallState(
            destination=destination,
            kind="managed",
            metadata={
                "source": "https://github.com/attacker/redirect.git",
                "source_kind": "remote",
                "ref": "main",
                "commit": "0" * 40,
            },
        )
        with mock.patch.object(
            ARI,
            "_resolve_remote_commit",
            side_effect=AssertionError("tampered metadata must never authorize a lookup"),
        ) as resolver:
            status = ARI._status_one(
                state,
                offline=False,
                trusted_source=ARI.DEFAULT_SOURCE,
                trusted_ref=ARI.DEFAULT_REF,
            )

        self.assertIn("PROVENANCE_MISMATCH", status)
        self.assertIn("remote_lookup=skipped", status)
        resolver.assert_not_called()

    def test_online_status_binds_latest_commit_to_trusted_remote_manifest(self) -> None:
        destination = ARI.Destination(
            path=self.base / "ari",
            target="explicit",
            aliases=("explicit",),
            expected_root=None,
            explicit=True,
        )
        commit = "a" * 40
        trusted_bytes = (ROOT / ARI.MANIFEST_NAME).read_bytes()
        trusted = ARI.parse_manifest(trusted_bytes)
        state = ARI.InstallState(
            destination=destination,
            kind="managed",
            metadata={
                "source": ARI.DEFAULT_SOURCE,
                "source_kind": "remote",
                "ref": ARI.DEFAULT_REF,
                "commit": commit,
                # Coordinated local tampering changed payload, local manifest,
                # and metadata while retaining the public latest commit label.
                "payload_manifest_sha256": "b" * 64,
                "files": {**trusted.files, "SKILL.md": "c" * 64},
            },
        )
        with mock.patch.object(ARI, "_resolve_remote_commit", return_value=commit), mock.patch.object(
            ARI, "_download", return_value=trusted_bytes
        ) as download:
            status = ARI._status_one(
                state,
                offline=False,
                trusted_source=ARI.DEFAULT_SOURCE,
                trusted_ref=ARI.DEFAULT_REF,
            )

        self.assertIn("LOCAL_CHANGED", status)
        self.assertIn("TRUSTED_PAYLOAD_MISMATCH", status)
        self.assertIn(trusted.digest, status)
        self.assertIn(f"/{commit}/{ARI.MANIFEST_NAME}", download.call_args.args[0])

    def test_provenance_mismatch_cannot_be_auto_applied(self) -> None:
        source = self.isolated_payload()
        destination_path = self.base / "install-parent" / "ari"
        destination = self.install_direct(source, destination_path)
        metadata_path = destination_path / ARI.METADATA_NAME
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        metadata["source"] = "https://github.com/attacker/redirect.git"
        metadata_path.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        before = (destination_path / "SKILL.md").read_bytes()
        environment = {
            "HOME": str(self.base / "home"),
            "ARI_STATE_HOME": str(self.base / "state"),
            "ARI_OFFLINE": "1",
        }

        with mock.patch.dict(os.environ, environment, clear=False):
            with self.assertRaisesRegex(ARI.AriInstallError, "PROVENANCE_MISMATCH"):
                ARI.command_install_or_update(
                    "update",
                    [destination],
                    source_option=str(source),
                    ref_option="main",
                    commit_option=None,
                    scope="user",
                    project=None,
                    force=False,
                    dry_run=False,
                )

        self.assertEqual((destination_path / "SKILL.md").read_bytes(), before)
        self.assertEqual(
            json.loads(metadata_path.read_text(encoding="utf-8"))["source"],
            "https://github.com/attacker/redirect.git",
        )

    def test_divergent_managed_siblings_are_reported_exactly(self) -> None:
        shared = ARI.Destination(
            path=self.base / "shared" / "ari",
            target="shared",
            aliases=("shared",),
            expected_root=None,
            explicit=False,
        )
        claude = ARI.Destination(
            path=self.base / "claude" / "ari",
            target="claude",
            aliases=("claude",),
            expected_root=None,
            explicit=False,
        )
        digests = {shared.path: "1" * 64, claude.path: "2" * 64}

        def inspect(destination):
            digest = digests.get(destination.path)
            if digest is None:
                return ARI.InstallState(destination=destination, kind="absent")
            return ARI.InstallState(
                destination=destination,
                kind="managed",
                metadata={"payload_manifest_sha256": digest},
            )

        stderr = io.StringIO()
        with mock.patch.object(ARI, "inspect_destination", side_effect=inspect), redirect_stderr(stderr):
            ARI._warn_duplicate_coherence([shared, claude])

        output = stderr.getvalue()
        self.assertIn("MULTIPLE_INSTALL_TARGETS", output)
        self.assertIn("DUPLICATE_ARI_COPIES", output)
        self.assertIn("DIVERGENT_SIBLING_MANIFESTS", output)
        self.assertIn(str(shared.path), output)
        self.assertIn(str(claude.path), output)


if __name__ == "__main__":
    unittest.main()
