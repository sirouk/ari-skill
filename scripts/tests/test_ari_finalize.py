from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


SCRIPTS = Path(__file__).resolve().parents[1]
TESTS = Path(__file__).resolve().parent
for candidate in (SCRIPTS, TESTS):
    if str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))

import ari_finalize
import ari_inventory
import ari_validate
from test_ari_validate import make_closed_run


class FinalizeRunTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.run, self.project = make_closed_run(Path(self.temporary.name))

    def test_publish_is_exact_and_lock_is_complete(self) -> None:
        draft = (self.run / "CANON.draft.md").read_bytes()
        lock = ari_finalize.finalize_run(self.run)
        self.assertEqual((self.run / "CANON.md").read_bytes(), draft)
        self.assertEqual(lock["schema"], "ari.canon_lock.v1")
        self.assertEqual(lock["draft"]["sha256"], hashlib.sha256(draft).hexdigest())
        self.assertEqual(lock["canon"]["sha256"], lock["draft"]["sha256"])
        self.assertEqual(lock["snapshot"]["id"], "ARI-SNAP-test")
        self.assertIn("claims.jsonl", lock["ledgers"])
        self.assertEqual(json.loads((self.run / "canon.lock.json").read_text()), lock)

    def test_existing_final_is_preserved_without_force(self) -> None:
        final = self.run / "CANON.md"
        final.write_text("operator canon\n", encoding="utf-8")
        with self.assertRaises(ari_finalize.FinalizationError):
            ari_finalize.finalize_run(self.run)
        self.assertEqual(final.read_text(encoding="utf-8"), "operator canon\n")
        self.assertFalse((self.run / "canon.lock.json").exists())

    def test_force_replacement_preserves_timestamped_backups(self) -> None:
        fixture_base = Path(self.temporary.name) / "force-replacement"
        fixture_base.mkdir()
        self.run, self.project = make_closed_run(
            fixture_base,
            prior_canon=b"operator canon\n",
        )
        final = self.run / "CANON.md"
        old_lock = self.run / "canon.lock.json"
        old_lock.write_bytes(b'{"old":true}\n')
        lock = ari_finalize.finalize_run(self.run, force=True)
        self.assertEqual(len(lock["backups"]), 2)
        backup_by_kind = {item["kind"]: Path(item["path"]) for item in lock["backups"]}
        self.assertEqual(backup_by_kind["canon"].read_bytes(), b"operator canon\n")
        self.assertEqual(backup_by_kind["lock"].read_bytes(), b'{"old":true}\n')
        self.assertEqual(backup_by_kind["canon"].parent, (self.run / "backups").resolve())
        self.assertEqual(backup_by_kind["lock"].parent, (self.run / "backups").resolve())
        self.assertNotEqual(final.read_bytes(), b"operator canon\n")

    def test_force_replacement_of_in_project_canon_leaves_no_subject_backup(self) -> None:
        fixture_base = Path(self.temporary.name) / "force-in-project-replacement"
        fixture_base.mkdir()
        self.run, self.project = make_closed_run(
            fixture_base,
            publication_in_project=True,
            prior_canon=b"operator canon inside project\n",
        )
        original_inventory = json.loads((self.run / "inventory.json").read_text(encoding="utf-8"))

        lock = ari_finalize.finalize_run(
            self.run,
            output=self.project / "CANON.md",
            force=True,
        )

        self.assertNotEqual(
            (self.project / "CANON.md").read_bytes(),
            b"operator canon inside project\n",
        )
        self.assertEqual(len(lock["backups"]), 1)
        backup = Path(lock["backups"][0]["path"])
        self.assertEqual(lock["backups"][0]["kind"], "canon")
        self.assertEqual(backup.parent, (self.run / "backups").resolve())
        self.assertEqual(backup.read_bytes(), b"operator canon inside project\n")
        self.assertEqual(
            sorted(path.relative_to(self.project).as_posix() for path in self.project.rglob("*") if path.is_file()),
            ["CANON.md", "src/app.py"],
        )
        future_inventory = ari_inventory.scan_inventory(
            self.project,
            exclude_globs=["CANON.md"],
            classify_vcs=False,
            captured_at="2026-01-02T00:00:00Z",
        )
        self.assertEqual(
            [item["path"] for item in future_inventory["items"]],
            [item["path"] for item in original_inventory["items"]],
        )
        self.assertFalse(
            any(".ari-backup." in item["path"] for item in future_inventory["items"])
        )

    def test_failed_validation_does_not_touch_existing_final_even_with_force(self) -> None:
        final = self.run / "CANON.md"
        final.write_bytes(b"operator canon\n")
        (self.project / "src" / "app.py").write_bytes(b"tampered\n")
        with self.assertRaises(ari_finalize.FinalizationError):
            ari_finalize.finalize_run(self.run, force=True)
        self.assertEqual(final.read_bytes(), b"operator canon\n")
        self.assertEqual(list(self.run.glob("CANON.md.ari-backup.*")), [])

    def test_draft_mutation_after_validation_aborts_without_publish(self) -> None:
        real_validate = ari_finalize.validate_run

        def validate_then_mutate(*args, **kwargs):
            result = real_validate(*args, **kwargs)
            (self.run / "CANON.draft.md").write_text("mutated after validation\n", encoding="utf-8")
            return result

        with mock.patch.object(ari_finalize, "validate_run", side_effect=validate_then_mutate):
            with self.assertRaises(ari_finalize.FinalizationError):
                ari_finalize.finalize_run(self.run)
        self.assertFalse((self.run / "CANON.md").exists())
        self.assertFalse((self.run / "canon.lock.json").exists())

    def test_ledger_mutation_after_validation_aborts_without_publish(self) -> None:
        real_validate = ari_finalize.validate_run

        def validate_then_mutate(*args, **kwargs):
            result = real_validate(*args, **kwargs)
            with (self.run / "claims.jsonl").open("a", encoding="utf-8") as handle:
                handle.write("\n")
            return result

        with mock.patch.object(ari_finalize, "validate_run", side_effect=validate_then_mutate):
            with self.assertRaises(ari_finalize.FinalizationError):
                ari_finalize.finalize_run(self.run)
        self.assertFalse((self.run / "CANON.md").exists())
        self.assertFalse((self.run / "canon.lock.json").exists())

    def test_subject_mutation_after_validation_aborts_without_publish(self) -> None:
        real_validate = ari_finalize.validate_run
        calls = 0

        def validate_then_mutate(*args, **kwargs):
            nonlocal calls
            calls += 1
            result = real_validate(*args, **kwargs)
            if calls == 1:
                (self.project / "src" / "app.py").write_text("def answer():\n    return 7\n", encoding="utf-8")
            return result

        with mock.patch.object(ari_finalize, "validate_run", side_effect=validate_then_mutate):
            with self.assertRaises(ari_finalize.FinalizationError):
                ari_finalize.finalize_run(self.run)
        self.assertFalse((self.run / "CANON.md").exists())
        self.assertFalse((self.run / "canon.lock.json").exists())

    def test_mutation_between_canon_and_lock_rolls_back(self) -> None:
        real_publish = ari_finalize._publish_staged

        def publish_then_mutate(staged, destination, *, force):
            real_publish(staged, destination, force=force)
            if Path(destination).name == "CANON.md":
                (self.run / "reports" / "challenge.md").write_text("changed during publish\n", encoding="utf-8")

        with mock.patch.object(ari_finalize, "_publish_staged", side_effect=publish_then_mutate):
            with self.assertRaises(ari_finalize.FinalizationError):
                ari_finalize.finalize_run(self.run)
        self.assertFalse((self.run / "CANON.md").exists())
        self.assertFalse((self.run / "canon.lock.json").exists())

    def test_subject_mutation_between_canon_and_lock_rolls_back(self) -> None:
        real_publish = ari_finalize._publish_staged

        def publish_then_mutate(staged, destination, *, force):
            real_publish(staged, destination, force=force)
            if Path(destination).name == "CANON.md":
                (self.project / "src" / "app.py").write_text("def answer():\n    return 9\n", encoding="utf-8")

        with mock.patch.object(ari_finalize, "_publish_staged", side_effect=publish_then_mutate):
            with self.assertRaises(ari_finalize.FinalizationError):
                ari_finalize.finalize_run(self.run)
        self.assertFalse((self.run / "CANON.md").exists())
        self.assertFalse((self.run / "canon.lock.json").exists())

    def test_coverage_mutation_between_canon_and_lock_rolls_back(self) -> None:
        real_publish = ari_finalize._publish_staged

        def publish_then_mutate(staged, destination, *, force):
            real_publish(staged, destination, force=force)
            if Path(destination).name == "CANON.md":
                (self.run / "coverage.json").write_text("{}\n", encoding="utf-8")

        with mock.patch.object(ari_finalize, "_publish_staged", side_effect=publish_then_mutate):
            with self.assertRaises(ari_finalize.FinalizationError):
                ari_finalize.finalize_run(self.run)
        self.assertFalse((self.run / "CANON.md").exists())
        self.assertFalse((self.run / "canon.lock.json").exists())

    def test_force_refuses_to_overwrite_concurrent_destination_edit(self) -> None:
        fixture_base = Path(self.temporary.name) / "force-concurrent"
        fixture_base.mkdir()
        self.run, self.project = make_closed_run(
            fixture_base,
            prior_canon=b"original canon\n",
        )
        final = self.run / "CANON.md"
        lock = self.run / "canon.lock.json"
        lock.write_bytes(b'{"original":true}\n')
        real_backup = ari_finalize._backup_existing
        calls = 0

        def backup_then_edit(path, previous, timestamp, *, backup_directory, kind):
            nonlocal calls
            result = real_backup(
                path,
                previous,
                timestamp,
                backup_directory=backup_directory,
                kind=kind,
            )
            calls += 1
            if calls == 2:
                final.write_bytes(b"concurrent operator edit\n")
            return result

        with mock.patch.object(ari_finalize, "_backup_existing", side_effect=backup_then_edit):
            with self.assertRaises(ari_finalize.FinalizationError):
                ari_finalize.finalize_run(self.run, force=True)
        self.assertEqual(final.read_bytes(), b"concurrent operator edit\n")
        self.assertEqual(lock.read_bytes(), b'{"original":true}\n')

    def test_rollback_never_clobbers_concurrent_destination_edit(self) -> None:
        final = self.run / "CANON.md"
        owner_edit = b"owner edit after canon publication\n"
        real_publish = ari_finalize._publish_staged

        def publish_then_edit_or_fail(staged, destination, *, force):
            if Path(destination).name == "canon.lock.json":
                raise OSError("injected lock publication failure")
            real_publish(staged, destination, force=force)
            if Path(destination).name == "CANON.md":
                final.write_bytes(owner_edit)

        with mock.patch.object(ari_finalize, "_publish_staged", side_effect=publish_then_edit_or_fail):
            with self.assertRaises(ari_finalize.FinalizationError):
                ari_finalize.finalize_run(self.run)

        self.assertEqual(final.read_bytes(), owner_edit)
        self.assertFalse((self.run / "canon.lock.json").exists())

    def test_finalizer_rejects_parent_identity_change_and_lock_redirect_into_subject(self) -> None:
        fixture_base = Path(self.temporary.name) / "parent-redirect-fixture"
        fixture_base.mkdir()
        output_parent = fixture_base / "publication"
        lock_parent = fixture_base / "lock-parent"
        output_parent.mkdir()
        lock_parent.mkdir()
        self.run, self.project = make_closed_run(
            fixture_base,
            publication_output=output_parent / "CANON.md",
        )
        displaced = lock_parent.with_name("lock-parent-displaced")
        real_validate = ari_finalize.validate_run
        calls = 0

        def validate_then_redirect(*args, **kwargs):
            nonlocal calls
            result = real_validate(*args, **kwargs)
            calls += 1
            if calls == 1:
                lock_parent.rename(displaced)
                lock_parent.symlink_to(self.project, target_is_directory=True)
            return result

        with mock.patch.object(ari_finalize, "validate_run", side_effect=validate_then_redirect):
            with self.assertRaisesRegex(ari_finalize.FinalizationError, "parent"):
                ari_finalize.finalize_run(
                    self.run,
                    output=output_parent / "CANON.md",
                    lock=lock_parent / "canon.lock.json",
                )

        self.assertFalse((output_parent / "CANON.md").exists())
        self.assertFalse((self.project / "canon.lock.json").exists())
        self.assertFalse((displaced / "canon.lock.json").exists())

    def test_finalizer_custody_includes_temp_named_validator_inputs(self) -> None:
        original = self.run / "reports" / "anatomy.md"
        hidden = self.run / "reports" / ".anatomy.tmp"
        original.rename(hidden)
        hidden_digest = hashlib.sha256(hidden.read_bytes()).hexdigest()
        sections_path = self.run / "sections.json"
        sections = json.loads(sections_path.read_text(encoding="utf-8"))
        anatomy_pass = sections["sections"][0]["passes"][0]
        anatomy_pass["report_path"] = "reports/.anatomy.tmp"
        anatomy_pass["report_sha256"] = hidden_digest
        sections_path.write_text(
            json.dumps(sections, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        # The path change is an intentional authored revision. Rebind that
        # exact revision so this regression reaches the finalizer's
        # post-validation input-tree custody check instead of failing the
        # earlier ready submission seal.
        scope = json.loads((self.run / "scope.json").read_text(encoding="utf-8"))
        submission_index = ari_validate.submission_tree_index(self.run, scope)
        run_path = self.run / "run.json"
        run = json.loads(run_path.read_text(encoding="utf-8"))
        run["readiness"]["submission_file_count"] = len(submission_index)
        run["readiness"]["submission_sha256"] = ari_validate.submission_tree_digest(
            submission_index
        )
        run_path.write_text(
            json.dumps(run, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        real_stage = ari_finalize._stage_bytes
        calls = 0

        def stage_then_mutate(destination, data):
            nonlocal calls
            staged = real_stage(destination, data)
            calls += 1
            if calls == 2:
                hidden.write_text("mutated after boundary validation\n", encoding="utf-8")
            return staged

        with mock.patch.object(ari_finalize, "_stage_bytes", side_effect=stage_then_mutate):
            with self.assertRaisesRegex(ari_finalize.FinalizationError, "input artifacts changed"):
                ari_finalize.finalize_run(self.run)

        self.assertFalse((self.run / "CANON.md").exists())
        self.assertFalse((self.run / "canon.lock.json").exists())

    def test_finalizer_rejects_symlinked_report_and_evidence_inputs(self) -> None:
        for label, relative in (
            ("report", Path("reports/anatomy.md")),
            ("evidence", Path("evidence/ARI-V-0001.json")),
        ):
            with self.subTest(label=label):
                fixture_base = Path(self.temporary.name) / f"symlink-{label}"
                fixture_base.mkdir()
                run, _ = make_closed_run(fixture_base)
                victim = run / relative
                outside = fixture_base / f"outside-{label}.bin"
                outside.write_bytes(victim.read_bytes())
                victim.unlink()
                victim.symlink_to(outside)

                with self.assertRaises(ari_finalize.FinalizationError):
                    ari_finalize.finalize_run(run)

                self.assertFalse((run / "CANON.md").exists())
                self.assertFalse((run / "canon.lock.json").exists())

    def test_custom_output_is_atomic_and_recorded(self) -> None:
        fixture_base = Path(self.temporary.name) / "in-project-publication"
        fixture_base.mkdir()
        self.run, self.project = make_closed_run(
            fixture_base,
            publication_in_project=True,
        )
        output = self.project / "CANON.md"
        lock = ari_finalize.finalize_run(self.run, output=output)
        self.assertTrue(output.is_file())
        self.assertEqual(lock["canon"]["path"], str(output.resolve()))

    def test_mismatched_explicit_output_creates_no_parent_directories(self) -> None:
        unauthorized_parent = Path(self.temporary.name) / "unauthorized" / "nested"
        unauthorized_output = unauthorized_parent / "CANON.md"

        with self.assertRaisesRegex(ari_finalize.FinalizationError, "frozen intended_output"):
            ari_finalize.finalize_run(self.run, output=unauthorized_output)

        self.assertFalse(unauthorized_parent.exists())
        self.assertFalse((self.run / "CANON.md").exists())
        self.assertFalse((self.run / "canon.lock.json").exists())

    def test_lock_cannot_overwrite_validator_input(self) -> None:
        run_bytes = (self.run / "run.json").read_bytes()
        with self.assertRaises(ari_finalize.FinalizationError):
            ari_finalize.finalize_run(self.run, lock=self.run / "run.json", force=True)
        self.assertEqual((self.run / "run.json").read_bytes(), run_bytes)
        self.assertFalse((self.run / "CANON.md").exists())

    def test_lock_must_remain_outside_subject_project(self) -> None:
        victim = self.project / "src" / "app.py"
        victim_bytes = victim.read_bytes()
        with self.assertRaises(ari_finalize.FinalizationError):
            ari_finalize.finalize_run(self.run, lock=victim, force=True)
        self.assertEqual(victim.read_bytes(), victim_bytes)
        self.assertFalse((self.run / "CANON.md").exists())

    def test_output_cannot_overwrite_snapshot_represented_source(self) -> None:
        victim = self.project / "src" / "app.py"
        victim_bytes = victim.read_bytes()
        with self.assertRaises(ari_finalize.FinalizationError):
            ari_finalize.finalize_run(self.run, output=victim, force=True)
        self.assertEqual(victim.read_bytes(), victim_bytes)
        self.assertFalse((self.run / "canon.lock.json").exists())

    def test_frozen_publication_prior_requires_exact_authorized_bytes(self) -> None:
        publication_parent = Path(self.temporary.name) / "frozen-publication"
        publication_parent.mkdir()
        output = publication_parent / "CANON.md"
        prior = b"operator canon frozen before imaging\n"
        output.write_bytes(prior)
        declared = self.run / "declared" / "prior-publication.md"
        declared.parent.mkdir(exist_ok=True)
        declared.write_bytes(prior)
        digest = hashlib.sha256(prior).hexdigest()
        bound = ari_finalize._prepare_bound_path(output)
        scope = {
            "publication": {
                "intended_output": str(output.resolve()),
                "prior_bytes": {
                    "basis": "DECLARED",
                    "bytes": len(prior),
                    "canonical_support": False,
                    "path": "declared/prior-publication.md",
                    "sha256": digest,
                    "status": "CAPTURED_DECLARED_NAVIGATION",
                },
                "replacement": {
                    "authorization_class": "output_replace",
                    "authorized": True,
                    "existing_at_freeze": True,
                    "requires_force_confirmation": True,
                },
            }
        }
        run = {"options": {"intended_output": str(output.resolve())}}
        try:
            self.assertEqual(
                ari_finalize._frozen_publication_prior(
                    scope, run, self.run, bound, force=True
                ),
                prior,
            )
            output.write_bytes(b"concurrent owner edit\n")
            with self.assertRaisesRegex(ari_finalize.FinalizationError, "no longer matches"):
                ari_finalize._frozen_publication_prior(
                    scope, run, self.run, bound, force=True
                )
        finally:
            bound.directory.close()


if __name__ == "__main__":
    unittest.main()
