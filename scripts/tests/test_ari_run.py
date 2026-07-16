#!/usr/bin/env python3
"""Hermetic regression tests for ari_run.py (all project probes stay local)."""

from __future__ import annotations

import json
import io
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock


SCRIPTS = Path(__file__).resolve().parents[1]
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import ari_run  # noqa: E402
import ari_validate  # noqa: E402


class RunTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="ari-run-test-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.project = self.base / "project"
        self.project.mkdir()
        (self.project / "README.md").write_text("# Subject\n", encoding="utf-8")
        (self.project / "src").mkdir()
        (self.project / "src" / "main.py").write_text("print('one')\n", encoding="utf-8")
        self.state = self.base / "state"
        manifest = SCRIPTS.parent / "payload.manifest.json"
        self.doctor = mock.patch.object(
            ari_run,
            "diagnose",
            return_value={
                "errors": [],
                "files_checked": 17,
                "manifest_sha256": ari_run._sha256_file(manifest),
                "ok": True,
                "root": str(SCRIPTS.parent),
                "warnings": [],
            },
        ).start()
        self.addCleanup(mock.patch.stopall)

    def load(self, run: Path, name: str) -> dict:
        return json.loads((run / name).read_text(encoding="utf-8"))

    def make_update_receipt(self) -> tuple[Path, Path, str, str]:
        destination = self.base / "managed-ari"
        destination.mkdir()
        (destination / "SKILL.md").write_text("managed ARI fixture\n", encoding="utf-8")
        manifest_bytes = b'{"schema":"fixture.payload"}\n'
        (destination / "payload.manifest.json").write_bytes(manifest_bytes)
        source = "https://github.com/sirouk/ari-skill.git"
        ref = "main"
        files = {"SKILL.md": ari_run._sha256_file(destination / "SKILL.md")}
        metadata = {
            "commit": "a" * 40,
            "destination": str(destination),
            "files": files,
            "payload_manifest_sha256": ari_run._sha256_bytes(manifest_bytes),
            "ref": ref,
            "schema": "ari.install.v1",
            "skill": "ari",
            "source": source,
            "source_kind": "remote",
        }
        metadata_bytes = (
            json.dumps(metadata, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        ).encode("utf-8")
        (destination / ".ari-install.json").write_bytes(metadata_bytes)
        info = os.lstat(destination)
        receipt = {
            "checked_at": ari_run.utc_now(),
            "destination": {
                "identity": {
                    "device": info.st_dev,
                    "inode": info.st_ino,
                    "kind": "directory",
                    "mode": stat.S_IMODE(info.st_mode),
                },
                "path": str(destination),
                "target": "explicit",
            },
            "installed": {
                "commit": metadata["commit"],
                "metadata_sha256": ari_run._sha256_bytes(metadata_bytes),
                "payload_custody_sha256": ari_run._current_update_payload_custody(
                    destination
                ),
                "payload_files_sha256": ari_run._sha256_bytes(
                    json.dumps(
                        files,
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=False,
                    ).encode("utf-8")
                ),
                "payload_manifest_file_sha256": ari_run._sha256_bytes(manifest_bytes),
                "payload_manifest_sha256": metadata["payload_manifest_sha256"],
                "state": "managed",
            },
            "mode": "online",
            "network": {"freshness": "remote-verified", "used": True},
            "result": {
                "local_integrity_status": "up_to_date",
                "reason": "UP_TO_DATE",
                "status": "up_to_date",
                "status_line_sha256": ari_run._sha256_bytes(b"fixture status"),
            },
            "schema": ari_run.UPDATE_RECEIPT_SCHEMA,
            "trusted_request": {
                "ref": ref,
                "ref_sha256": ari_run._sha256_bytes(ref.encode("utf-8")),
                "source": ari_run._sanitise_install_source(source),
                "source_sha256": ari_run._sha256_bytes(source.encode("utf-8")),
            },
        }
        receipt_path = self.base / "update-preflight.json"
        receipt_path.write_text(
            json.dumps(receipt, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return destination, receipt_path, source, ref

    def make_publishable_prior(self, *, run_id: str = "prior") -> tuple[Path, Path, dict]:
        prior = ari_run.start_run(
            self.project,
            state_home=self.state,
            run_id=run_id,
            profile="canon",
            topology="cross-model",
            classify_vcs=False,
        )
        claim = {
            "id": "ARI-C-PRIOR-1",
            "schema": "ari.claim.v1",
            "summary": "A prior material claim used to exercise incremental partitioning.",
        }
        ari_run._atomic_write_bytes(
            prior / "claims.jsonl",
            (json.dumps(claim, sort_keys=True) + "\n").encode("utf-8"),
        )
        canon = self.project / "CANON.md"
        canon.write_text("# Prior canon\n\nNavigation bytes.\n", encoding="utf-8")
        (prior / "CANON.draft.md").write_bytes(canon.read_bytes())
        ari_run.atomic_write_json(
            prior / "coverage.json",
            {"schema": "ari.coverage.v1", "status": "CURRENT_CLOSED"},
        )
        ari_run.atomic_write_json(
            prior / "validation.json",
            {"schema": "ari.validation.v1", "status": "CURRENT_CLOSED"},
        )
        snapshot = self.load(prior, "snapshot.json")
        inventory = self.load(prior, "inventory.json")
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
        lock = {
            "canon": {"path": str(canon), "sha256": ari_run._sha256_file(canon)},
            "coverage": {
                "path": str(prior / "coverage.json"),
                "sha256": ari_run._sha256_file(prior / "coverage.json"),
            },
            "draft": {
                "path": str(prior / "CANON.draft.md"),
                "sha256": ari_run._sha256_file(prior / "CANON.draft.md"),
            },
            "evidence_index": {"files": 0, "receipts": 0, "sha256": "e" * 64},
            "finalized_at": "2026-07-16T12:00:01Z",
            "inventory": {
                "id": inventory["inventory_id"],
                "path": str(prior / "inventory.json"),
                "sha256": ari_run._sha256_file(prior / "inventory.json"),
            },
            "ledgers": {
                name: ari_run._sha256_file(prior / name) for name in ledger_names
            },
            "profile": "canon",
            "publication_boundary": {
                "derived_paths_excluded_from_post_publish_drift": ["CANON.md"],
                "project_root": str(self.project.resolve()),
            },
            "run": {
                "path": str(prior / "run.json"),
                "sha256": ari_run._sha256_file(prior / "run.json"),
            },
            "run_id": self.load(prior, "run.json")["run_id"],
            "schema": "ari.canon_lock.v1",
            "snapshot": {
                "id": snapshot["snapshot_id"],
                "path": str(prior / "snapshot.json"),
                "sha256": ari_run._sha256_file(prior / "snapshot.json"),
            },
            "strict_citations": True,
            "topology": "cross-model",
            "universe": {"id": inventory["universe_id"], "revision": 1},
            "validated_at": "2026-07-16T12:00:00Z",
            "validation_status": "CURRENT_CLOSED",
            "validation": {
                "path": str(prior / "validation.json"),
                "sha256": ari_run._sha256_file(prior / "validation.json"),
            },
            "validator": {"coverage_schema": "ari.coverage.v1", "version": "1.0.0"},
        }
        ari_run.atomic_write_json(prior / "canon.lock.json", lock)
        return prior, canon, lock

    def test_start_creates_private_versioned_draft_workspace(self) -> None:
        run = ari_run.start_run(
            self.project,
            state_home=self.state,
            run_id="test-start",
            profile="canon",
            topology="solo-repeat",
            classify_vcs=False,
        )
        self.assertTrue(run.is_dir())
        self.assertEqual(stat.S_IMODE(run.stat().st_mode), 0o700)
        expected = {
            "run.json",
            "scope.json",
            "snapshot.json",
            "inventory.json",
            "sections.json",
            "edges.jsonl",
            "claims.jsonl",
            "disagreements.jsonl",
            "CANON.draft.md",
            "questions.md",
        }
        self.assertTrue(expected.issubset({path.name for path in run.iterdir()}))
        for directory in ("evidence", "packets", "reports", "snapshots", "diffs"):
            path = run / directory
            self.assertTrue(path.is_dir())
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
        for name in expected:
            self.assertEqual(stat.S_IMODE((run / name).stat().st_mode), 0o600)
        self.assertFalse((run / "CANON.md").exists())

        run_doc = self.load(run, "run.json")
        scope = self.load(run, "scope.json")
        snapshot = self.load(run, "snapshot.json")
        inventory = self.load(run, "inventory.json")
        sections = self.load(run, "sections.json")
        self.assertEqual(run_doc["schema"], "ari.run.v1")
        self.assertEqual(scope["schema"], "ari.scope.v1")
        self.assertEqual(snapshot["schema"], "ari.snapshot.v1")
        self.assertEqual(inventory["schema"], "ari.inventory.v1")
        self.assertEqual(sections["schema"], "ari.sections.v1")
        self.assertEqual(run_doc["state"], "DRAFT")
        self.assertEqual(run_doc["universe_id"], inventory["universe_id"])
        self.assertEqual(run_doc["challenge_sweeps"], [])
        self.assertTrue(run_doc["validation_plan"]["final_zero_yield_challenge_sweep_required"])
        self.assertEqual(run_doc["validation_results"], [])
        self.assertEqual(scope["action_policy"]["static_reads"], True)
        self.assertEqual(scope["action_policy"]["network"], False)
        self.assertEqual(scope["action_policy"]["repo_scripts"], False)
        self.assertFalse(scope["confidentiality"]["external_sharing_authorized"])
        self.assertIn("methodology", run_doc)
        self.assertEqual(run_doc["methodology"]["identity"], "ari-skill")
        self.assertEqual(run_doc["methodology"]["integrity"]["status"], "PASSED")
        self.assertEqual(
            run_doc["methodology"]["execution_custody"],
            ari_run.execution_custody(SCRIPTS.parent),
        )
        self.assertTrue(snapshot["files"])
        self.assertEqual(snapshot["inventory_id"], inventory["inventory_id"])
        self.assertEqual(snapshot["freshness"]["mode"], "verify")
        self.assertTrue(all(section["id"].startswith("ARI-SEC-") for section in sections["sections"]))
        owned = {item for section in sections["sections"] for item in section["item_ids"]}
        self.assertEqual(owned, {item["id"] for item in inventory["items"]})
        self.assertEqual(sections["issue_dispositions"], {})

        draft = (run / "CANON.draft.md").read_text(encoding="utf-8")
        self.assertIn("test-start", draft)
        self.assertIn(snapshot["snapshot_id"], draft)
        self.assertNotIn("{{RUN_ID}}", draft)
        self.assertNotIn("{{UNIVERSE_ID}}", draft)

    def test_derive_is_exact_deterministic_and_non_mutating(self) -> None:
        run = ari_run.start_run(
            self.project,
            state_home=self.state,
            run_id="derive-exact",
            profile="canon",
            topology="solo-repeat",
            classify_vcs=False,
        )
        before = {
            name: (run / name).read_bytes()
            for name in ("run.json", "scope.json", "sections.json", "CANON.draft.md")
        }

        first = ari_run.derive_authoring_scaffold(run)
        second = ari_run.derive_authoring_scaffold(run)
        self.assertEqual(first, second)
        self.assertEqual(first["schema"], "ari.authoring-scaffold.v1")
        surfaces = first["canon_surfaces"]
        self.assertEqual(len(surfaces), 22)
        self.assertEqual(
            [(record["surface_id"], record["heading"]) for record in surfaces],
            [
                (ari_validate._canon_surface_id(heading), heading)
                for heading in ari_validate.CANON_SURFACE_HEADINGS
            ],
        )
        scope = self.load(run, "scope.json")
        scope_hash = ari_run._sha256_file(run / "scope.json")
        scope_record = next(
            record
            for record in surfaces
            if record["heading"] == "Scope, permissions, and limitations"
        )
        self.assertEqual(scope_record["state"], "VALIDATOR_DERIVED")
        self.assertEqual(scope_record["scope_sha256"], scope_hash)
        self.assertEqual(
            scope_record["scope_summary_sha256"],
            ari_validate._scope_surface_summary_digest(scope),
        )
        self.assertEqual(
            first["exact_canon_bodies"]["Scope, permissions, and limitations"],
            ari_validate._scope_surface_markdown(scope, scope_hash),
        )
        rendered = io.StringIO()
        with redirect_stdout(rendered):
            self.assertEqual(
                ari_run.main(
                    ["derive", "--run", str(run), "--format", "scope-markdown"]
                ),
                0,
            )
        self.assertEqual(
            rendered.getvalue().rstrip("\n"),
            first["exact_canon_bodies"]["Scope, permissions, and limitations"],
        )
        self.assertEqual(first["exact_canon_bodies"]["Change report"], "No prior canon baseline")
        self.assertTrue(first["author_required_surface_ids"])
        self.assertTrue(
            all(
                record["state"] == "AUTHOR_REQUIRED"
                for record in surfaces
                if record["surface_id"] in first["author_required_surface_ids"]
            )
        )
        self.assertEqual(
            before,
            {
                name: (run / name).read_bytes()
                for name in ("run.json", "scope.json", "sections.json", "CANON.draft.md")
            },
        )

    def test_derive_external_output_preserves_ready_seal_and_refuses_custody_paths(self) -> None:
        run = ari_run.start_run(
            self.project,
            state_home=self.state,
            run_id="derive-output",
            profile="canon",
            topology="solo-repeat",
            classify_vcs=False,
        )
        ari_run.ready_run(run)
        ready_before = (run / "run.json").read_bytes()
        destination = self.base / "authoring-scaffold.json"
        written = ari_run.write_authoring_scaffold(run, destination)
        self.assertEqual(written, destination.resolve())
        self.assertEqual(json.loads(destination.read_text(encoding="utf-8"))["schema"], "ari.authoring-scaffold.v1")
        self.assertEqual((run / "run.json").read_bytes(), ready_before)

        with self.assertRaisesRegex(ari_run.RunError, "already exists"):
            ari_run.write_authoring_scaffold(run, destination)
        ari_run.write_authoring_scaffold(run, destination, force=True)
        with self.assertRaisesRegex(ari_run.RunError, "outside run custody"):
            ari_run.write_authoring_scaffold(run, run / "derived.json")
        with self.assertRaisesRegex(ari_run.RunError, "outside the read-only subject"):
            ari_run.write_authoring_scaffold(run, self.project / "derived.json")
        self.assertEqual((run / "run.json").read_bytes(), ready_before)

    def test_derive_rejects_scope_that_no_longer_matches_run_custody(self) -> None:
        run = ari_run.start_run(
            self.project,
            state_home=self.state,
            run_id="derive-stale-scope",
            profile="canon",
            topology="solo-repeat",
            classify_vcs=False,
        )
        scope = self.load(run, "scope.json")
        scope["exclude_globs"].append("late-policy-change/**")
        ari_run.atomic_write_json(run / "scope.json", scope)
        with self.assertRaisesRegex(ari_run.RunError, "scope custody hash mismatch"):
            ari_run.derive_authoring_scaffold(run)

    def test_pre_freeze_policy_and_declared_publication_are_explicit(self) -> None:
        existing = self.project / "CANON.md"
        existing.write_text("# Existing navigation\n", encoding="utf-8")
        external = self.base / "external"
        external.mkdir()
        (external / "service.txt").write_text("external\n", encoding="utf-8")
        external_inventory = self.base / " external inventory.json "
        ari_run.atomic_write_json(
            external_inventory,
            ari_run.scan_inventory(external, classify_vcs=False),
        )

        run = ari_run.start_run(
            self.project,
            state_home=self.state,
            run_id="explicit-freeze",
            profile="canon",
            topology="cross-model",
            classify_vcs=False,
            allowed_actions=["output_replace"],
            materiality_policy="Anything crossing a process boundary is material.",
            budget_minutes=90,
            stop_policy="Stop only after the challenge sweep yields zero.",
            runtime_ttl_seconds=300,
            external_ttl_seconds=600,
            confidentiality_boundary="local test fixture",
            external_sharing_boundary="no sharing",
            environment_descriptors=["staging=Linux staging image digest sha256:abc"],
            tool_descriptors=["python=CPython 3 test interpreter"],
            represented_external_roots=["billing=https://billing.example.invalid"],
            external_root_images=[f"worker={external_inventory}"],
        )
        scope = self.load(run, "scope.json")
        inventory = self.load(run, "inventory.json")
        publication = scope["publication"]
        self.assertEqual(publication["intended_output"], str(existing.resolve()))
        self.assertEqual(publication["derived_subject_path"], "CANON.md")
        self.assertTrue(publication["excluded_from_subject_inventory"])
        self.assertTrue(publication["replacement"]["authorized"])
        self.assertEqual(
            publication["prior_bytes"]["status"], "CAPTURED_DECLARED_NAVIGATION"
        )
        declared = run / publication["prior_bytes"]["path"]
        self.assertEqual(declared.read_bytes(), existing.read_bytes())
        self.assertEqual(stat.S_IMODE(declared.stat().st_mode), 0o400)
        self.assertFalse(any(item["path"] == "CANON.md" for item in inventory["items"]))
        self.assertIn("CANON.md", inventory["scope"]["exclude_globs"])
        policy = scope["analysis_policy"]
        self.assertEqual(policy["budget"]["wall_clock_minutes"], 90)
        self.assertEqual(policy["materiality"]["basis"], "OPERATOR")
        self.assertEqual(policy["ttl"]["runtime_receipt_seconds"], 300)
        self.assertEqual(policy["ttl"]["external_receipt_seconds"], 600)
        self.assertEqual(scope["confidentiality"]["boundary"], "local test fixture")
        roots = {record["id"]: record for record in scope["root_model"]["external_roots"]}
        self.assertEqual(roots["billing"]["representation"], "OPAQUE_ATTESTED")
        self.assertEqual(roots["worker"]["representation"], "SEPARATELY_IMAGED")
        imported = run / roots["worker"]["custody"]["path"]
        self.assertEqual(ari_run._sha256_file(imported), roots["worker"]["custody"]["sha256"])
        self.assertEqual(stat.S_IMODE(imported.stat().st_mode), 0o400)

    def test_output_symlink_ancestry_cannot_escape_the_canonical_root(self) -> None:
        outside = self.base / "outside"
        outside.mkdir()
        (self.project / "docs").symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(ari_run.RunError, "symlink.*output ancestry"):
            ari_run.start_run(
                self.project,
                state_home=self.state,
                run_id="symlink-output",
                classify_vcs=False,
                intended_output="docs/CANON.md",
            )
        self.assertFalse(self.state.exists())

    def test_custody_reader_rejects_swap_to_symlink_race(self) -> None:
        source = self.base / "source.json"
        moved = self.base / "source.original.json"
        target = self.base / "target.json"
        source.write_text('{"source": true}\n', encoding="utf-8")
        target.write_text('{"target": true}\n', encoding="utf-8")
        original_open = os.open
        swapped = False

        def swap_before_open(path, flags, *args, **kwargs):
            nonlocal swapped
            if not swapped and Path(path) == source:
                swapped = True
                source.rename(moved)
                source.symlink_to(target)
            return original_open(path, flags, *args, **kwargs)

        with mock.patch.object(ari_run.os, "open", side_effect=swap_before_open):
            with self.assertRaisesRegex(ari_run.RunError, "cannot read|changed before"):
                ari_run._read_stable_regular_file(source, "race fixture")

    def test_default_freeze_policies_and_update_awareness_are_not_omitted(self) -> None:
        run = ari_run.start_run(
            self.project,
            state_home=self.state,
            run_id="defaults-explicit",
            classify_vcs=False,
        )
        scope = self.load(run, "scope.json")
        awareness = self.load(run, "run.json")["methodology"]["update_awareness"]
        self.assertEqual(scope["analysis_policy"]["budget"]["wall_clock_status"], "NO_CLI_CAP")
        self.assertTrue(scope["analysis_policy"]["materiality"]["policy"])
        self.assertTrue(scope["analysis_policy"]["stop"]["policy"])
        self.assertEqual(scope["publication"]["prior_bytes"]["status"], "ABSENT")
        self.assertEqual(scope["root_model"]["canonical_root_count"], 1)
        self.assertEqual(awareness["status"], "unmanaged")
        self.assertEqual(awareness["decision"], "not_applicable")
        self.assertFalse(awareness["ari_run_checked_for_updates"])
        self.assertFalse(awareness["network_used"])

    def test_update_preflight_receipt_is_imported_verified_and_conflict_checked(self) -> None:
        destination, receipt_path, source, ref = self.make_update_receipt()
        receipt_sha256 = ari_run._sha256_file(receipt_path)
        managed_methodology = {
            "identity": "ari-skill",
            "managed_install": True,
            "payload_manifest": {"present": True},
        }
        with mock.patch.object(
            ari_run, "_running_skill_root", return_value=destination.resolve()
        ), mock.patch.object(
            ari_run, "_methodology_provenance", return_value=managed_methodology
        ):
            run = ari_run.start_run(
                self.project,
                state_home=self.state,
                run_id="update-awareness",
                classify_vcs=False,
                update_status="up_to_date",
                update_decision="continue_without_update",
                update_receipt=receipt_path,
                update_receipt_sha256=receipt_sha256,
                update_source=source,
                update_ref=ref,
            )
        awareness = self.load(run, "run.json")["methodology"]["update_awareness"]
        self.assertEqual(awareness["status"], "up_to_date")
        self.assertEqual(awareness["decision"], "continue_without_update")
        self.assertEqual(awareness["receipt_sha256"], receipt_sha256)
        self.assertEqual(awareness["basis"], "verified_preflight_receipt")
        self.assertTrue(awareness["ari_run_checked_for_updates"])
        imported = run / "declared" / "update-preflight.json"
        self.assertEqual(imported.read_bytes(), receipt_path.read_bytes())
        self.assertEqual(stat.S_IMODE(imported.stat().st_mode), 0o400)

        with mock.patch.object(
            ari_run, "_running_skill_root", return_value=destination.resolve()
        ), mock.patch.object(
            ari_run, "_methodology_provenance", return_value=managed_methodology
        ), self.assertRaisesRegex(ari_run.RunError, "conflicts with the verified"):
            ari_run.start_run(
                self.project,
                state_home=self.state,
                run_id="conflicting-update-awareness",
                classify_vcs=False,
                update_status="update_available",
                update_receipt=receipt_path,
                update_source=source,
                update_ref=ref,
            )

        with self.assertRaisesRegex(ari_run.RunError, "requires --update-receipt"):
            ari_run.start_run(
                self.project,
                state_home=self.state,
                run_id="free-standing-update-awareness",
                classify_vcs=False,
                update_status="up_to_date",
            )

    def test_update_receipt_missing_and_symlink_inputs_fail_before_run_creation(self) -> None:
        destination, receipt_path, source, ref = self.make_update_receipt()
        managed_methodology = {"identity": "ari-skill", "managed_install": True}
        receipt_link = self.base / "receipt-link.json"
        receipt_link.symlink_to(receipt_path)
        cases = (
            (self.base / "missing-receipt.json", "cannot inspect"),
            (receipt_link, "refusing symlink"),
        )
        for index, (candidate, message) in enumerate(cases):
            state = self.base / f"missing-state-{index}"
            with self.subTest(candidate=candidate), mock.patch.object(
                ari_run, "_running_skill_root", return_value=destination.resolve()
            ), mock.patch.object(
                ari_run, "_methodology_provenance", return_value=managed_methodology
            ), self.assertRaisesRegex(ari_run.RunError, message):
                ari_run.start_run(
                    self.project,
                    state_home=state,
                    run_id=f"invalid-receipt-{index}",
                    classify_vcs=False,
                    update_receipt=candidate,
                    update_source=source,
                    update_ref=ref,
                )
            self.assertFalse(state.exists())

    def test_update_receipt_inside_subject_is_rejected_before_inventory(self) -> None:
        destination, receipt_path, source, ref = self.make_update_receipt()
        inside = self.project / "update-preflight.json"
        shutil.copy2(receipt_path, inside)
        state = self.base / "inside-receipt-state"
        with mock.patch.object(
            ari_run, "_running_skill_root", return_value=destination.resolve()
        ), mock.patch.object(
            ari_run,
            "_methodology_provenance",
            return_value={"identity": "ari-skill", "managed_install": True},
        ), self.assertRaisesRegex(ari_run.RunError, "outside the canonical project root"):
            ari_run.start_run(
                self.project,
                state_home=state,
                run_id="inside-update-receipt",
                classify_vcs=False,
                update_receipt=inside,
                update_source=source,
                update_ref=ref,
            )
        self.assertFalse(state.exists())
        with self.assertRaisesRegex(ari_run.RunError, "external update-receipt custody is impossible"):
            ari_run._verify_update_receipt(
                receipt_path,
                subject_root=Path("/"),
                trusted_source=source,
                trusted_ref=ref,
            )

    def test_profile_specific_default_topology_and_survey_challenge_plan(self) -> None:
        survey = ari_run.start_run(
            self.project,
            state_home=self.state,
            run_id="survey-default",
            profile="survey",
            classify_vcs=False,
        )
        survey_run = self.load(survey, "run.json")
        self.assertEqual(survey_run["topology"], "solo-single")
        self.assertEqual(self.load(survey, "scope.json")["topology"], "solo-single")
        self.assertEqual(self.load(survey, "snapshot.json")["topology"], "solo-single")
        challenge = survey_run["validation_plan"]["challenge_sweep"]
        self.assertFalse(challenge["required"])
        self.assertFalse(challenge["applicable"])
        self.assertFalse(challenge["closure_evidence"])
        self.assertTrue(challenge["optional_same_lane"])
        self.assertFalse(
            survey_run["validation_plan"]["final_zero_yield_challenge_sweep_required"]
        )

        canon = ari_run.start_run(
            self.project,
            state_home=self.state,
            run_id="canon-default",
            profile="canon",
            classify_vcs=False,
        )
        self.assertEqual(self.load(canon, "run.json")["topology"], "solo-repeat")

    def test_solo_single_is_rejected_outside_survey(self) -> None:
        with self.assertRaisesRegex(ari_run.RunError, "only for the Survey"):
            ari_run.start_run(
                self.project,
                state_home=self.state,
                run_id="invalid-solo-single",
                profile="canon",
                topology="solo-single",
                classify_vcs=False,
            )
        self.assertFalse(self.state.exists())

    def test_cli_parser_defers_topology_default_to_selected_profile(self) -> None:
        survey = ari_run._parser().parse_args(["start", "--profile", "survey"])
        canon = ari_run._parser().parse_args(["start", "--profile", "canon"])
        managed = ari_run._parser().parse_args(
            [
                "start",
                "--profile",
                "incremental",
                "--prior-lock",
                "/tmp/prior.lock",
                "--update-status",
                "up_to_date",
                "--update-decision",
                "auto_updated_reloaded_before_run",
            ]
        )
        self.assertIsNone(survey.topology)
        self.assertIsNone(canon.topology)
        self.assertEqual(managed.prior_lock, "/tmp/prior.lock")
        self.assertEqual(managed.update_status, "up_to_date")
        self.assertEqual(managed.update_decision, "auto_updated_reloaded_before_run")

    def test_integrity_failure_prevents_any_run_state_creation(self) -> None:
        self.doctor.return_value = {
            "errors": ["payload digest mismatch: SKILL.md"],
            "files_checked": 17,
            "ok": False,
            "root": str(SCRIPTS.parent),
            "warnings": [],
        }
        with self.assertRaisesRegex(ari_run.RunError, "payload integrity check failed"):
            ari_run.start_run(
                self.project,
                state_home=self.state,
                run_id="integrity-failure",
                classify_vcs=False,
            )
        self.assertFalse(self.state.exists())

    def test_install_source_provenance_strips_ssh_credentials(self) -> None:
        source = ari_run._sanitise_install_source(
            "ssh://alice:super-secret@example.invalid:2222/org/ari.git?token=also-secret#main"
        )
        self.assertEqual(source, "ssh://example.invalid:2222/org/ari.git")
        self.assertNotIn("alice", source)
        self.assertNotIn("secret", source)
        scp = ari_run._sanitise_install_source(
            "deploy@example.invalid:org/ari.git?token=secret#main"
        )
        self.assertEqual(scp, "ssh-scp://example.invalid/org/ari.git")
        self.assertNotIn("deploy", scp)
        self.assertNotIn("secret", scp)

    def test_start_records_only_explicit_dynamic_authorizations(self) -> None:
        run = ari_run.start_run(
            self.project,
            state_home=self.state,
            run_id="authorized-actions",
            classify_vcs=False,
            allowed_actions=["build_test", "external_model_sharing"],
        )
        scope = self.load(run, "scope.json")
        self.assertTrue(scope["action_policy"]["build_test"])
        self.assertTrue(scope["action_policy"]["external_model_sharing"])
        self.assertFalse(scope["action_policy"]["network"])
        self.assertTrue(scope["confidentiality"]["external_sharing_authorized"])
        self.assertIn("build_test", scope["allowed_actions"])

        with self.assertRaises(ari_run.RunError):
            ari_run.start_run(
                self.project,
                state_home=self.state,
                run_id="bad-action",
                classify_vcs=False,
                allowed_actions=["invented"],
            )

    def test_incremental_start_imports_verified_custody_and_builds_semantic_delta(self) -> None:
        prior, canon, lock = self.make_publishable_prior()
        prior_snapshot = self.load(prior, "snapshot.json")
        prior_inventory_bytes = (prior / "inventory.json").read_bytes()
        (self.project / "src" / "main.py").write_text("print('changed')\n", encoding="utf-8")

        run = ari_run.start_run(
            self.project,
            state_home=self.state,
            run_id="incremental",
            profile="incremental",
            topology="cross-model",
            classify_vcs=False,
            prior_run=prior,
            baseline_profile="canon",
            allowed_actions=["output_replace"],
        )
        run_doc = self.load(run, "run.json")
        current = self.load(run, "snapshot.json")
        incremental = run_doc["incremental"]
        self.assertEqual(run_doc["baseline_snapshot_id"], prior_snapshot["snapshot_id"])
        self.assertNotEqual(run_doc["baseline_snapshot_id"], run_doc["current_snapshot_id"])
        self.assertEqual(current["parent_snapshot_id"], prior_snapshot["snapshot_id"])
        self.assertEqual(incremental["baseline_profile"], "canon")
        self.assertEqual(incremental["target_profile"], "canon")
        imported_inventory = (
            run / "snapshots" / prior_snapshot["snapshot_id"] / "inventory.json"
        )
        self.assertEqual(imported_inventory.read_bytes(), prior_inventory_bytes)
        self.assertEqual(stat.S_IMODE(imported_inventory.stat().st_mode), 0o400)
        imported_lock = run / incremental["prior_canon_lock"]["path"]
        self.assertEqual(ari_run._sha256_file(imported_lock), incremental["prior_canon_lock"]["sha256"])
        self.assertEqual(ari_run._sha256_file(imported_lock), ari_run._sha256_file(prior / "canon.lock.json"))
        self.assertEqual(
            (run / incremental["prior_canon"]["path"]).read_bytes(), canon.read_bytes()
        )
        for name, reference in incremental["prior_ledgers"].items():
            self.assertEqual(
                ari_run._sha256_file(run / reference["path"]), lock["ledgers"][name]
            )

        delta = incremental["delta"]
        diff = self.load(run, delta["inventory_diff"]["path"])
        self.assertEqual(diff["schema"], "ari.inventory-diff.v1")
        self.assertEqual(diff["from_snapshot_id"], run_doc["baseline_snapshot_id"])
        self.assertEqual(diff["to_snapshot_id"], run_doc["current_snapshot_id"])
        self.assertIn("src/main.py", {record["path"] for record in diff["changed"]})
        self.assertEqual(delta["stale_claim_ids"], ["ARI-C-PRIOR-1"])
        self.assertEqual(delta["invalidated_claim_ids"], ["ARI-C-PRIOR-1"])
        self.assertEqual(delta["prior_claim_count"], 1)
        self.assertTrue(delta["partition_complete"])
        self.assertFalse(delta["dependency_invalidation_complete"])
        self.assertTrue(delta["runtime_ttl_expiry_checked"])
        classification = set().union(
            delta["added_claim_ids"],
            delta["removed_claim_ids"],
            delta["changed_claim_ids"],
            delta["revived_claim_ids"],
            delta["stale_claim_ids"],
            delta["disputed_claim_ids"],
            delta["retained_claim_ids"],
        )
        self.assertEqual(classification, {"ARI-C-PRIOR-1"})
        scope = self.load(run, "scope.json")
        self.assertEqual(scope["publication"]["intended_output"], str(canon.resolve()))
        self.assertEqual(
            scope["publication"]["prior_bytes"]["status"],
            "CAPTURED_DECLARED_NAVIGATION",
        )
        validation = ari_validate.validate_run(run, strict=False, write_coverage=False)
        incremental_validation = validation.coverage["denominators"]["incremental"]
        self.assertTrue(incremental_validation["prior_lock_valid"])
        self.assertFalse(incremental_validation["delta_complete"])
        self.assertTrue(
            any(
                "cannot be mapped to any claim dependency" in error
                or "invalidated_section_ids is not the exact" in error
                for error in validation.errors
            ),
            validation.errors,
        )

        swapped = self.load(run, "run.json")
        swapped_delta = swapped["incremental"]["delta"]
        swapped_delta["stale_claim_ids"] = []
        swapped_delta["removed_claim_ids"] = ["ARI-C-PRIOR-1"]
        ari_run.atomic_write_json(run / "run.json", swapped)
        swapped_validation = ari_validate.validate_run(
            run, strict=False, write_coverage=False
        )
        self.assertTrue(
            any(
                "removed_claim_ids is not the exact machine-proven removal set"
                in error
                for error in swapped_validation.errors
            ),
            swapped_validation.errors,
        )

        (self.project / "README.md").write_text("# Refreshed subject\n", encoding="utf-8")
        refreshed = ari_run.refresh_run(run)
        refreshed_run = self.load(run, "run.json")
        refreshed_delta = refreshed_run["incremental"]["delta"]
        refreshed_diff = self.load(run, refreshed_delta["inventory_diff"]["path"])
        self.assertEqual(
            refreshed_diff["from_snapshot_id"], refreshed_run["baseline_snapshot_id"]
        )
        self.assertEqual(refreshed_diff["to_snapshot_id"], refreshed["snapshot_id"])
        self.assertEqual(refreshed_delta["stale_claim_ids"], ["ARI-C-PRIOR-1"])
        self.assertIn("reset conservatively", refreshed_run["incremental"]["refresh_reset"])

    def test_incremental_start_fails_closed_on_malformed_or_unpublishable_custody(self) -> None:
        prior, _, lock = self.make_publishable_prior(run_id="bad-prior")
        lock["validation_status"] = "STALE"
        ari_run.atomic_write_json(prior / "canon.lock.json", lock)
        with self.assertRaisesRegex(ari_run.RunError, "not publishable current custody"):
            ari_run.start_run(
                self.project,
                state_home=self.state,
                run_id="must-not-exist",
                profile="incremental",
                classify_vcs=False,
                prior_run=prior,
            )
        self.assertFalse(any(path.name == "ARI-R-must-not-exist" for path in self.state.rglob("*")))

    def test_incremental_requires_exactly_one_prior_source(self) -> None:
        with self.assertRaisesRegex(ari_run.RunError, "requires --prior-run or --prior-lock"):
            ari_run.start_run(
                self.project,
                state_home=self.state,
                run_id="missing-prior",
                profile="incremental",
                classify_vcs=False,
            )

    def test_internal_explicit_state_is_omitted_from_subject_inventory(self) -> None:
        internal_state = self.project / ".ari-state"
        run = ari_run.start_run(
            self.project,
            state_home=internal_state,
            run_id="internal-state",
            classify_vcs=False,
        )
        inventory = self.load(run, "inventory.json")
        self.assertFalse(
            any(item["path"].startswith(".ari-state") for item in inventory["items"])
        )
        self.assertTrue(
            any(
                item["path"] == ".ari-state" and item["policy_id"] == "default-ari-state"
                for item in inventory["omissions"]
            )
        )

    def test_implicit_unwritable_default_falls_back_to_secure_temp(self) -> None:
        fallback = self.base / "fallback-state"
        with mock.patch.dict(os.environ, {}, clear=False), mock.patch.object(
            ari_run, "_default_state_home", return_value=Path("/dev/null/ari-impossible")
        ), mock.patch.object(ari_run, "_temporary_state_home", return_value=fallback):
            os.environ.pop("ARI_STATE_HOME", None)
            run = ari_run.start_run(
                self.project,
                run_id="fallback",
                classify_vcs=False,
            )
        document = self.load(run, "run.json")
        self.assertEqual(document["state_home_source"], "secure_temp_fallback")
        self.assertEqual(Path(document["state_home"]), fallback.resolve())
        self.assertEqual(stat.S_IMODE(fallback.stat().st_mode), 0o700)

    def test_explicit_unwritable_state_does_not_silently_fallback(self) -> None:
        with self.assertRaises((ari_run.RunError, OSError)):
            ari_run.start_run(
                self.project,
                state_home=Path("/dev/null/ari-impossible"),
                run_id="must-fail",
                classify_vcs=False,
            )

    def test_live_diff_and_refresh_expose_staleness_without_overwriting_ledgers(self) -> None:
        run = ari_run.start_run(
            self.project,
            state_home=self.state,
            run_id="refresh",
            classify_vcs=False,
        )
        before_run = self.load(run, "run.json")
        before_snapshot = before_run["current_snapshot_id"]
        sections_before = (run / "sections.json").read_bytes()
        (self.project / "src" / "main.py").write_text("print('two')\n", encoding="utf-8")
        (self.project / "new.txt").write_text("new\n", encoding="utf-8")

        live = ari_run.diff_run(run)
        self.assertTrue(live["stale"])
        self.assertEqual(live["to_snapshot_id"], "live")
        self.assertIn("new.txt", live["added"])
        refresh = ari_run.refresh_run(run)
        self.assertTrue(refresh["stale"])
        self.assertNotEqual(refresh["snapshot_id"], before_snapshot)
        self.assertEqual((run / "sections.json").read_bytes(), sections_before)
        after_run = self.load(run, "run.json")
        self.assertEqual(after_run["status"], "STALE_RESCAN_REQUIRED")
        self.assertTrue(after_run["analysis_staleness"]["stale"])
        self.assertEqual(after_run["universe_id"], self.load(run, "inventory.json")["universe_id"])
        self.assertFalse(ari_run.diff_run(run)["stale"])
        stored = ari_run.diff_run(
            run,
            from_snapshot_id=before_snapshot,
            to_snapshot_id=refresh["snapshot_id"],
        )
        self.assertTrue(stored["stale"])
        self.assertTrue((run / "diffs" / Path(after_run["last_diff"]).name).is_file())

    def test_ready_is_explicit_fresh_handoff_and_reseals_submission(self) -> None:
        run = ari_run.start_run(
            self.project,
            state_home=self.state,
            run_id="ready",
            classify_vcs=False,
        )
        result = ari_run.ready_run(run)
        document = self.load(run, "run.json")
        self.assertEqual(result["status"], "READY_FOR_VALIDATION")
        self.assertEqual(document["state"], "READY_FOR_VALIDATION")
        self.assertEqual(document["status"], "READY_FOR_VALIDATION")
        self.assertEqual(document["ready_snapshot_id"], document["current_snapshot_id"])
        self.assertEqual(document["readiness"]["snapshot_id"], document["current_snapshot_id"])
        self.assertRegex(document["readiness"]["submission_sha256"], r"^[0-9a-f]{64}$")
        self.assertGreater(document["readiness"]["submission_file_count"], 0)
        resealed = ari_run.ready_run(run)
        self.assertNotEqual(resealed["ready_at"], result["ready_at"])
        self.assertEqual(
            self.load(run, "run.json")["readiness"]["submission_sha256"],
            document["readiness"]["submission_sha256"],
        )

        (self.project / "README.md").write_text("changed after readiness\n", encoding="utf-8")
        with self.assertRaisesRegex(ari_run.RunError, "subject changed"):
            ari_run.ready_run(run)

    def test_ready_rejects_scope_custody_change(self) -> None:
        run = ari_run.start_run(
            self.project,
            state_home=self.state,
            run_id="ready-custody",
            classify_vcs=False,
        )
        scope = self.load(run, "scope.json")
        scope["action_policy"]["network"] = True
        ari_run.atomic_write_json(run / "scope.json", scope)
        with self.assertRaisesRegex(ari_run.RunError, "scope custody hash mismatch"):
            ari_run.ready_run(run)

    def test_refresh_always_reopens_ready_run_even_when_byte_clean(self) -> None:
        run = ari_run.start_run(
            self.project,
            state_home=self.state,
            run_id="ready-refresh",
            classify_vcs=False,
        )
        ari_run.ready_run(run)
        result = ari_run.refresh_run(run)
        document = self.load(run, "run.json")
        self.assertFalse(result["stale"])
        self.assertEqual(document["state"], "DRAFT")
        self.assertEqual(document["status"], "STALE_RESCAN_REQUIRED")
        self.assertNotIn("ready_at", document)
        self.assertNotIn("ready_snapshot_id", document)
        self.assertNotIn("readiness", document)

    def test_no_git_snapshot_is_explicit(self) -> None:
        run = ari_run.start_run(
            self.project,
            state_home=self.state,
            run_id="no-git",
            classify_vcs=True,
        )
        git = self.load(run, "snapshot.json")["git"]
        self.assertIn(git["status"], {"not_repository", "git_unavailable", "timeout", "error"})
        self.assertIn("dirty", git)

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_git_dirty_untracked_and_submodule_metadata_are_captured_locally(self) -> None:
        subprocess.run(["git", "init", "-q", str(self.project)], check=True)
        subprocess.run(
            ["git", "-C", str(self.project), "config", "user.email", "ari@example.invalid"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(self.project), "config", "user.name", "ARI Test"], check=True
        )
        subprocess.run(["git", "-C", str(self.project), "add", "README.md", "src/main.py"], check=True)
        subprocess.run(
            ["git", "-C", str(self.project), "commit", "-q", "-m", "fixture"], check=True
        )
        (self.project / "untracked.txt").write_text("local\n", encoding="utf-8")
        run = ari_run.start_run(
            self.project,
            state_home=self.state,
            run_id="git",
            classify_vcs=True,
        )
        snapshot = self.load(run, "snapshot.json")
        git = snapshot["git"]
        self.assertEqual(git["status"], "repository")
        self.assertRegex(git["head"], r"^[0-9a-f]{40}$")
        self.assertTrue(git["dirty"])
        self.assertGreaterEqual(git["untracked_item_count"], 1)
        self.assertEqual(git["submodule_scan_status"], "ok")
        self.assertEqual(git["submodules"], [])

    def test_cli_prints_run_path_and_fail_on_change_uses_exit_three(self) -> None:
        output = io.StringIO()
        with redirect_stdout(output):
            returncode = ari_run.main(
                [
                    "start",
                    "--root",
                    str(self.project),
                    "--state-home",
                    str(self.state),
                    "--run-id",
                    "cli",
                    "--no-vcs",
                ]
            )
        self.assertEqual(returncode, 0)
        run = Path(output.getvalue().strip())
        self.assertTrue(run.is_dir())
        (self.project / "README.md").write_text("changed\n", encoding="utf-8")
        difference = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "ari_run.py"),
                "diff",
                "--run",
                str(run),
                "--fail-on-change",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(difference.returncode, 3, difference.stderr.decode())
        self.assertTrue(json.loads(difference.stdout)["stale"])


if __name__ == "__main__":
    unittest.main()
