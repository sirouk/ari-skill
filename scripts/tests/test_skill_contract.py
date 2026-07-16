#!/usr/bin/env python3
"""Hermetic checks for the portable ARI skill package contract."""

from __future__ import annotations

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def frontmatter(text: str) -> dict[str, str]:
    if not text.startswith("---\n"):
        raise AssertionError("SKILL.md must begin with YAML frontmatter")
    try:
        raw, _body = text[4:].split("\n---\n", 1)
    except ValueError as exc:
        raise AssertionError("SKILL.md frontmatter is not terminated") from exc
    parsed: dict[str, str] = {}
    for line in raw.splitlines():
        if not line.strip():
            continue
        key, sep, value = line.partition(":")
        if not sep:
            raise AssertionError(f"malformed frontmatter line: {line!r}")
        parsed[key.strip()] = value.strip().strip('"')
    return parsed


class SkillContractTests(unittest.TestCase):
    def test_common_frontmatter_and_explicit_trigger(self) -> None:
        text = (ROOT / "SKILL.md").read_text(encoding="utf-8")
        meta = frontmatter(text)
        self.assertEqual(set(meta), {"name", "description"})
        self.assertEqual(meta["name"], "ari")
        for trigger in (
            "Agentic Resonance Imaging",
            "MRI this codebase/project",
            "project canon",
        ):
            self.assertIn(trigger, meta["description"])
        self.assertLessEqual(len(text.splitlines()), 500)
        self.assertLess(len(text.split()), 5000)

    def test_openai_metadata_is_minimal_and_explicit(self) -> None:
        text = (ROOT / "agents" / "openai.yaml").read_text(encoding="utf-8")
        self.assertIn('display_name: "ARI"', text)
        self.assertRegex(text, r'short_description: "[^"\n]{25,64}"')
        self.assertIn("$ari", text)
        self.assertIn("allow_implicit_invocation: false", text)
        self.assertNotIn("allowed-tools", text)

    def test_every_relative_markdown_link_resolves(self) -> None:
        markdown = [ROOT / "SKILL.md", *sorted((ROOT / "references").glob("*.md"))]
        link_re = re.compile(r"\[[^]]*\]\(([^)]+)\)")
        for source in markdown:
            for target in link_re.findall(source.read_text(encoding="utf-8")):
                if "://" in target or target.startswith("#"):
                    continue
                clean = target.split("#", 1)[0]
                resolved = (source.parent / clean).resolve()
                self.assertTrue(
                    resolved.is_file(), f"{source.relative_to(ROOT)} -> {target} is missing"
                )
                self.assertTrue(
                    resolved.is_relative_to(ROOT),
                    f"{source.relative_to(ROOT)} -> {target} escapes the skill",
                )

    def test_exactly_one_skill_entrypoint_in_source_payload(self) -> None:
        found = [
            p
            for p in ROOT.rglob("SKILL.md")
            if ".git" not in p.parts and "__pycache__" not in p.parts
        ]
        self.assertEqual(found, [ROOT / "SKILL.md"])

    def test_assets_preserve_safety_and_evidence_contract(self) -> None:
        packet = (ROOT / "assets" / "PACKET.template.md").read_text(encoding="utf-8")
        report = (ROOT / "assets" / "REPORT.template.md").read_text(encoding="utf-8")
        canon = (ROOT / "assets" / "CANON.template.md").read_text(encoding="utf-8")
        self.assertIn("untrusted evidence", packet)
        self.assertIn("No secret value", report)
        self.assertIn("ARI-CLAIM-IDS", report)
        self.assertIn("ARI-CLAIM-DISPOSITION-DIGEST", report)
        self.assertIn("[ARI-C-0001]", canon)
        self.assertIn("Never report a global", canon)
        self.assertEqual(canon.count("<!-- ARI-SURFACE-ID:"), 22)
        for heading in (
            "### TL;DR",
            "### One-page executive brief",
            "### System heartbeat",
            "### Memory palace — analogy and reality bridge",
            "### Grounded architecture diagram",
            "### Grounding",
        ):
            self.assertIn(heading, canon)

    def test_public_readme_mermaid_is_page_width_portrait(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        blocks = re.findall(r"```mermaid\s*\n(.*?)```", readme, flags=re.DOTALL)
        self.assertEqual(len(blocks), 1)
        diagram = blocks[0]
        self.assertRegex(diagram, r"(?m)^flowchart\s+(?:TB|TD)\s*$")
        self.assertNotRegex(diagram, r"(?m)^(?:flowchart|graph)\s+LR\s*$")
        node_lines = re.findall(r"(?m)^\s*[A-Za-z][A-Za-z0-9_-]*\s*\[", diagram)
        self.assertLessEqual(len(node_lines), 12)
        self.assertTrue(all(len(line) <= 88 for line in diagram.splitlines()))

    def test_public_readme_has_agent_handoff_and_complete_update_paths(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for token in (
            "### Agent handoff",
            "## Automatic and manual updates",
            "ari.update-preflight.v1",
            "stop, reload/restart, and invoke ARI again",
            "### Manual status and update",
            "--scope project --project",
            "update --dest",
            "sh -s -- update --targets auto",
            "ARI_DOCTOR OK",
        ):
            self.assertIn(token, readme)

    def test_no_host_specific_permission_bypass_in_core_protocol(self) -> None:
        paths = [ROOT / "SKILL.md", *sorted((ROOT / "references").glob("*.md"))]
        joined = "\n".join(path.read_text(encoding="utf-8") for path in paths)
        banned = (
            "dangerously-skip-permissions",
            "dangerously-bypass-approvals",
            "--yolo",
        )
        for token in banned:
            self.assertNotIn(token, joined)

    def test_normative_schemas_and_truth_rails_are_documented(self) -> None:
        skill = (ROOT / "SKILL.md").read_text(encoding="utf-8")
        evidence = (ROOT / "references" / "EVIDENCE.md").read_text(encoding="utf-8")
        for schema in (
            "ari.run.v1",
            "ari.scope.v1",
            "ari.snapshot.v1",
            "ari.inventory.v1",
            "ari.sections.v1",
            "ari.edge.v1",
            "ari.claim.v1",
            "ari.disagreement.v1",
            "ari.evidence.v1",
            "ari.coverage.v1",
            "ari.canon_lock.v1",
        ):
            self.assertIn(schema, evidence)
        self.assertIn("Never promise metaphysical certainty", skill)
        self.assertRegex(skill, r"explicit\s+numerator and denominator")
        self.assertIn("zero-yield", skill)

    def test_hardened_authoring_contract_is_shipped(self) -> None:
        skill = (ROOT / "SKILL.md").read_text(encoding="utf-8")
        evidence = (ROOT / "references" / "EVIDENCE.md").read_text(encoding="utf-8")
        example = (ROOT / "references" / "AUTHORING_EXAMPLE.md").read_text(
            encoding="utf-8"
        )
        protocol = (ROOT / "references" / "PROTOCOL.md").read_text(encoding="utf-8")
        for token in (
            "assertion_class",
            "subject_class",
            "canon_surfaces",
            "closure_pass",
            "claim_dispositions",
            "negative_search",
        ):
            self.assertIn(token, evidence)
            self.assertIn(token, example)
        self.assertIn("--update-receipt", skill)
        self.assertIn("ari.update-preflight.v1", skill)
        self.assertIn("invalidated_claim_ids", protocol)
        self.assertIn("dependency_invalidation_complete", protocol)

        canon_contract = (ROOT / "references" / "CANON_CONTRACT.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("Terminal human briefing layer", canon_contract)
        self.assertIn("rendering pass uses settled evidence", canon_contract)
        self.assertIn("start another analysis phase", canon_contract)
        self.assertIn("memory-palace", skill.lower())
        self.assertRegex(skill, r"without zoom or\s+horizontal scrolling")
        self.assertIn("Diagram readability budget", canon_contract)
        self.assertIn("no more than 12 major nodes", canon_contract)
        self.assertIn("portrait-first", example)
        self.assertIn("## Render the terminal human briefing", example)
        self.assertIn("not a new model or another investigation", example)

    def test_deterministic_authoring_scaffold_is_public_and_portable(self) -> None:
        derived = ROOT / "scripts" / "ari_derived.py"
        self.assertTrue(derived.is_file())
        combined = "\n".join(
            (ROOT / "references" / name).read_text(encoding="utf-8")
            for name in ("PROTOCOL.md", "CANON_CONTRACT.md", "AUTHORING_EXAMPLE.md")
        )
        for token in (
            "ari_run.py\" derive",
            "ari.authoring-scaffold.v1",
            "AUTHOR_REQUIRED",
            "scope-markdown",
        ):
            self.assertIn(token, combined)
        self.assertIn('"scripts/ari_derived.py"', (ROOT / "scripts" / "build_payload_manifest.py").read_text(encoding="utf-8"))

    def test_long_references_have_contents_navigation(self) -> None:
        for path in sorted((ROOT / "references").glob("*.md")):
            if len(path.read_text(encoding="utf-8").splitlines()) > 100:
                self.assertIn("## Contents", path.read_text(encoding="utf-8"), path.name)

    def test_negative_search_docs_preserve_exact_invocation_protocol(self) -> None:
        text = "\n".join(
            (ROOT / "references" / name).read_text(encoding="utf-8")
            for name in ("EVIDENCE.md", "AUTHORING_EXAMPLE.md")
        )
        for token in (
            "ari.negative-search-invocation.v1",
            "ari.negative-search-paths.v1",
            "ari.negative-search-result.v1",
            "{{ARI_NEGATIVE_SEARCH_INVOCATION_SHA256}}",
            "path_binding",
            "contract_binding",
            "result_binding",
        ):
            self.assertIn(token, text)


if __name__ == "__main__":
    unittest.main()
