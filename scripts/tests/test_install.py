from __future__ import annotations

import fcntl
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


ROOT = Path(__file__).resolve().parents[2]
INSTALLER = ROOT / "install.sh"


def canonical_json(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode()


class InstallerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="ari install ü ")
        self.base = Path(self.temporary.name)
        self.home = self.base / "home with spaces Ω"
        self.home.mkdir()
        self.state = self.base / "state"
        self.source = self.base / "source clone"
        self._copy_payload_source(self.source)
        self.env = os.environ.copy()
        self.env.update(
            {
                "HOME": str(self.home),
                "ARI_STATE_HOME": str(self.state),
                "PYTHONDONTWRITEBYTECODE": "1",
                "ARI_OFFLINE": "1",
            }
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _copy_payload_source(self, target: Path) -> None:
        manifest = json.loads((ROOT / "payload.manifest.json").read_text())
        # Keep the fixture usable while a newly added runtime awaits the one
        # final release-manifest regeneration.
        for relative in (
            "references/AUTHORING_EXAMPLE.md",
            "scripts/ari_derived.py",
        ):
            manifest["files"].setdefault(relative, "0" * 64)
        for relative in manifest["files"]:
            source = ROOT.joinpath(*relative.split("/"))
            destination = target.joinpath(*relative.split("/"))
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)
        # Re-hash the isolated fixture bytes. This keeps installer tests
        # hermetic even when an unrelated runtime file is concurrently being
        # edited by another development lane; source-manifest currency has its
        # own dedicated release test.
        manifest["files"] = {
            relative: hashlib.sha256(target.joinpath(*relative.split("/")).read_bytes()).hexdigest()
            for relative in manifest["files"]
        }
        (target / "payload.manifest.json").write_bytes(canonical_json(manifest))

    def run_installer(self, *arguments: str, ok: bool = True) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            [str(INSTALLER), *arguments],
            cwd=ROOT,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if ok and result.returncode:
            self.fail(f"installer failed ({result.returncode}):\nstdout={result.stdout}\nstderr={result.stderr}")
        if not ok and result.returncode == 0:
            self.fail(f"installer unexpectedly succeeded:\nstdout={result.stdout}\nstderr={result.stderr}")
        return result

    def rebuild_fixture_manifest(self) -> None:
        path = self.source / "payload.manifest.json"
        document = json.loads(path.read_text())
        document["files"] = {
            relative: hashlib.sha256(self.source.joinpath(*relative.split("/")).read_bytes()).hexdigest()
            for relative in document["files"]
        }
        path.write_bytes(canonical_json(document))

    def test_aliases_deduplicate_and_installed_payload_is_complete(self) -> None:
        result = self.run_installer(
            "install", "--source", str(self.source), "--targets", "shared,codex,gemini,opencode,cursor,copilot"
        )
        destination = self.home / ".agents" / "skills" / "ari"
        self.assertEqual(result.stdout.count("INSTALLED destination="), 1)
        self.assertTrue((destination / "install.sh").is_file())
        self.assertFalse((destination / "scripts" / "tests").exists())
        self.assertFalse((destination / ".git").exists())
        self.assertEqual(list(destination.rglob("SKILL.md")), [destination / "SKILL.md"])
        doctor = subprocess.run(
            ["python3", str(destination / "scripts" / "ari_doctor.py"), "--skill-dir", str(destination)],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(doctor.returncode, 0, doctor.stderr)
        self.assertIn("ARI_DOCTOR OK", doctor.stdout)
        runtime_import = subprocess.run(
            [
                "python3",
                "-c",
                (
                    "import sys; "
                    f"sys.path.insert(0, {str(destination / 'scripts')!r}); "
                    "import ari_derived, ari_run, ari_validate; "
                    "assert ari_run.AUTHORING_SCAFFOLD_SCHEMA == 'ari.authoring-scaffold.v1'"
                ),
            ],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(runtime_import.returncode, 0, runtime_import.stderr)
        derive_help = subprocess.run(
            ["python3", str(destination / "scripts" / "ari_run.py"), "derive", "--help"],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(derive_help.returncode, 0, derive_help.stderr)
        self.assertIn("scope-markdown", derive_help.stdout)
        status = subprocess.run(
            [str(destination / "install.sh"), "status", "--offline"],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(status.returncode, 0, status.stderr)
        self.assertIn("UP_TO_DATE", status.stdout)

    def test_no_argument_checkout_installs_local_and_installed_copy_checks_status(self) -> None:
        # Run the fixture checkout's wrapper so its default source is itself,
        # with no network and no explicit command or source option.
        result = subprocess.run(
            [str(self.source / "install.sh")],
            cwd=self.source,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        destination = self.home / ".agents" / "skills" / "ari"
        metadata = json.loads((destination / ".ari-install.json").read_text())
        self.assertEqual(Path(metadata["source"]), self.source.resolve())
        status = subprocess.run(
            [str(destination / "install.sh")],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(status.returncode, 0, status.stderr)
        self.assertIn("UP_TO_DATE", status.stdout)

    def test_user_target_overrides_and_project_paths(self) -> None:
        claude = self.base / "Claude Config ü"
        hermes = self.base / "Hermes Home ü"
        self.env.update({"CLAUDE_CONFIG_DIR": str(claude), "HERMES_HOME": str(hermes)})
        self.run_installer("install", "--source", str(self.source), "--targets", "claude,hermes")
        self.assertTrue((claude / "skills" / "ari" / "SKILL.md").is_file())
        self.assertTrue((hermes / "skills" / "software-development" / "ari" / "SKILL.md").is_file())

        project = self.base / "project Ω"
        project.mkdir()
        self.run_installer(
            "install", "--source", str(self.source), "--scope", "project", "--project", str(project),
            "--targets", "shared,claude"
        )
        self.assertTrue((project / ".agents" / "skills" / "ari" / "SKILL.md").is_file())
        self.assertTrue((project / ".claude" / "skills" / "ari" / "SKILL.md").is_file())
        refused = self.run_installer(
            "install", "--source", str(self.source), "--scope", "project", "--project", str(project),
            "--targets", "hermes", ok=False
        )
        self.assertIn("explicit --dest", refused.stderr)

    def test_empty_host_root_overrides_use_home_defaults(self) -> None:
        self.env.update({"AGENTS_HOME": "", "CLAUDE_CONFIG_DIR": "", "HERMES_HOME": ""})
        self.run_installer("install", "--source", str(self.source), "--targets", "all")
        self.assertTrue((self.home / ".agents" / "skills" / "ari" / "SKILL.md").is_file())
        self.assertTrue((self.home / ".claude" / "skills" / "ari" / "SKILL.md").is_file())
        self.assertTrue(
            (self.home / ".hermes" / "skills" / "software-development" / "ari" / "SKILL.md").is_file()
        )

    def test_auto_detects_configuration_without_launching_agents(self) -> None:
        for directory in (self.home / ".agents", self.home / ".claude", self.home / ".hermes"):
            directory.mkdir()
        bin_dir = self.base / "bin"
        bin_dir.mkdir()
        marker = self.base / "agent-was-launched"
        for name in ("codex", "claude", "hermes"):
            executable = bin_dir / name
            executable.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
            executable.chmod(0o755)
        self.env["PATH"] = f"{bin_dir}:{self.env.get('PATH', '')}"
        self.run_installer("install", "--source", str(self.source), "--targets", "auto")
        self.assertFalse(marker.exists())
        self.assertTrue((self.home / ".agents" / "skills" / "ari").is_dir())
        self.assertTrue((self.home / ".claude" / "skills" / "ari").is_dir())
        self.assertTrue((self.home / ".hermes" / "skills" / "software-development" / "ari").is_dir())

    def test_unmanaged_and_local_change_refusal_force_preserves_backups(self) -> None:
        destination = self.base / "explicit destination Ω"
        destination.mkdir()
        (destination / "user.txt").write_text("do not discard")
        refused = self.run_installer(
            "install", "--source", str(self.source), "--dest", str(destination), ok=False
        )
        self.assertIn("unmanaged", refused.stderr.lower())
        forced = self.run_installer(
            "install", "--source", str(self.source), "--dest", str(destination), "--force"
        )
        backup = Path(json.loads(forced.stdout.split("BACKUP_PRESERVED path=", 1)[1].splitlines()[0]))
        self.assertEqual((backup / "user.txt").read_text(), "do not discard")

        skill = destination / "SKILL.md"
        skill.write_text(skill.read_text() + "\nlocal edit\n")
        status = self.run_installer("status", "--dest", str(destination), "--offline")
        self.assertIn("LOCAL_CHANGED", status.stdout)
        self.assertIn("SKILL.md", status.stdout)
        refused_update = self.run_installer("update", "--dest", str(destination), ok=False)
        self.assertIn("locally changed", refused_update.stderr)
        forced_uninstall = self.run_installer("uninstall", "--dest", str(destination), "--force")
        self.assertFalse(destination.exists())
        self.assertIn("BACKUP_PRESERVED", forced_uninstall.stdout)

    def test_idempotent_reinstall_and_normal_uninstall(self) -> None:
        destination = self.base / "idempotent"
        self.run_installer("install", "--source", str(self.source), "--dest", str(destination))
        metadata = destination / ".ari-install.json"
        before = metadata.stat().st_mtime_ns
        second = self.run_installer("install", "--source", str(self.source), "--dest", str(destination))
        self.assertIn("UP_TO_DATE", second.stdout)
        self.assertEqual(before, metadata.stat().st_mtime_ns)
        result = self.run_installer("uninstall", "--dest", str(destination))
        self.assertIn("UNINSTALLED", result.stdout)
        self.assertFalse(destination.exists())

    def test_update_never_inherits_mutable_metadata_provenance(self) -> None:
        destination = self.base / "provenance-bound"
        self.run_installer("install", "--source", str(self.source), "--dest", str(destination))
        original_license = (destination / "LICENSE.txt").read_bytes()

        malicious = self.base / "attacker selected source"
        self._copy_payload_source(malicious)
        (malicious / "LICENSE.txt").write_text("manifest-valid but not operator-authorized\n")
        malicious_manifest = json.loads((malicious / "payload.manifest.json").read_text())
        malicious_manifest["files"]["LICENSE.txt"] = hashlib.sha256(
            (malicious / "LICENSE.txt").read_bytes()
        ).hexdigest()
        (malicious / "payload.manifest.json").write_bytes(canonical_json(malicious_manifest))

        metadata_path = destination / ".ari-install.json"
        metadata = json.loads(metadata_path.read_text())
        metadata["source"] = str(malicious)
        metadata["ref"] = "attacker-ref"
        metadata_path.write_bytes(canonical_json(metadata))

        refused = self.run_installer("update", "--dest", str(destination), ok=False)
        self.assertIn("requires explicit --source", refused.stderr)
        self.assertEqual((destination / "LICENSE.txt").read_bytes(), original_license)

        mismatch = self.run_installer(
            "update", "--dest", str(destination), "--source", str(self.source), ok=False
        )
        self.assertIn("PROVENANCE_MISMATCH", mismatch.stderr)
        self.assertEqual((destination / "LICENSE.txt").read_bytes(), original_license)

        repaired = self.run_installer(
            "update", "--dest", str(destination), "--source", str(self.source), "--force"
        )
        self.assertIn("UPDATED", repaired.stdout)
        repaired_metadata = json.loads(metadata_path.read_text())
        self.assertEqual(Path(repaired_metadata["source"]), self.source.resolve())

    def test_symlink_install_mode_is_not_available(self) -> None:
        destination = self.base / "no-symlink-mode"
        cli = self.run_installer(
            "install", "--source", str(self.source), "--dest", str(destination),
            "--mode", "symlink", ok=False
        )
        self.assertIn("unrecognized arguments", cli.stderr)
        self.assertFalse(destination.exists())

        env = self.env.copy()
        env["ARI_MODE"] = "symlink"
        result = subprocess.run(
            [str(INSTALLER), "install", "--source", str(self.source), "--dest", str(destination)],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("copy-mode payloads only", result.stderr)
        self.assertFalse(destination.exists())

    def test_destination_symlink_is_never_followed_outside_the_skills_root(self) -> None:
        outside = self.base / "outside managed install"
        self.run_installer("install", "--source", str(self.source), "--dest", str(outside))
        expected = self.home / ".agents" / "skills" / "ari"
        expected.parent.mkdir(parents=True)
        expected.symlink_to(outside, target_is_directory=True)

        refused = self.run_installer("uninstall", "--targets", "shared", ok=False)
        self.assertIn("unmanaged", refused.stderr.lower())
        self.assertTrue(expected.is_symlink())
        self.assertTrue((outside / "SKILL.md").is_file())

        forced = self.run_installer("uninstall", "--targets", "shared", "--force")
        self.assertFalse(expected.exists())
        self.assertFalse(expected.is_symlink())
        self.assertTrue((outside / "SKILL.md").is_file())
        backup = Path(json.loads(forced.stdout.split("BACKUP_PRESERVED path=", 1)[1].splitlines()[0]))
        self.assertTrue(backup.is_symlink())
        self.assertEqual(backup.resolve(), outside.resolve())

    def test_runtime_help_does_not_create_bytecode_or_local_change(self) -> None:
        destination = self.base / "bytecode-clean"
        self.run_installer("install", "--source", str(self.source), "--dest", str(destination))
        runtime_env = self.env.copy()
        runtime_env.pop("PYTHONDONTWRITEBYTECODE", None)
        for script in ("ari_run.py", "ari_finalize.py"):
            result = subprocess.run(
                ["python3", "-X", "pycache_prefix=", str(destination / "scripts" / script), "--help"],
                env=runtime_env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(list(destination.rglob("__pycache__")), [])
        status = subprocess.run(
            [str(destination / "install.sh"), "status", "--offline"],
            env=runtime_env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(status.returncode, 0, status.stderr)
        self.assertIn("UP_TO_DATE", status.stdout)

    def test_curl_pipe_ignores_cwd_helper_and_python_module_shadowing(self) -> None:
        installer_text = INSTALLER.read_text(encoding="utf-8")
        for attack in ("helper", "module"):
            with self.subTest(attack=attack):
                cwd = self.base / f"bootstrap-{attack}"
                cwd.mkdir()
                marker = cwd / "executed"
                if attack == "helper":
                    helper = cwd / "scripts" / "ari_update_check.py"
                    helper.parent.mkdir()
                    helper.write_text(
                        f"from pathlib import Path\nPath({str(marker)!r}).write_text('executed')\n",
                        encoding="utf-8",
                    )
                else:
                    (cwd / "hashlib.py").write_text(
                        f"open({str(marker)!r}, 'w').write('executed')\n",
                        encoding="utf-8",
                    )
                env = self.env.copy()
                env["ARI_SOURCE"] = "not-a-github-source"
                result = subprocess.run(
                    ["sh", "-s", "--", "--help"],
                    input=installer_text,
                    cwd=cwd,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("curl-piped installation supports GitHub sources", result.stderr)
                self.assertFalse(marker.exists(), f"bootstrap executed the CWD {attack}")

    def test_curl_bootstrap_peels_annotated_tag_before_raw_fetch(self) -> None:
        installer_text = INSTALLER.read_text(encoding="utf-8")
        bootstrap = installer_text.split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
        helper_bytes = b"raise SystemExit(0)\n"
        manifest_bytes = canonical_json(
            {
                "schema": "ari.payload-manifest.v1",
                "algorithm": "sha256",
                "files": {
                    "scripts/ari_update_check.py": hashlib.sha256(helper_bytes).hexdigest(),
                },
            }
        )
        tag_object = "1" * 40
        commit = "2" * 40
        fetched: list[str] = []

        class Response:
            def __init__(self, data: bytes) -> None:
                self.data = data

            def __enter__(self) -> "Response":
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def read(self) -> bytes:
                return self.data

        def urlopen(request: object, timeout: int) -> Response:
            del timeout
            url = request.full_url  # type: ignore[attr-defined]
            fetched.append(url)
            if url.endswith("/payload.manifest.json"):
                return Response(manifest_bytes)
            if url.endswith("/scripts/ari_update_check.py"):
                return Response(helper_bytes)
            raise AssertionError(f"unexpected bootstrap URL: {url}")

        def run(arguments: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            del kwargs
            if arguments[:2] == ["git", "ls-remote"]:
                output = (
                    f"{tag_object}\trefs/tags/v1\n"
                    f"{commit}\trefs/tags/v1^{{}}\n"
                )
                return subprocess.CompletedProcess(arguments, 0, output, "")
            return subprocess.CompletedProcess(arguments, 0, "", "")

        environment = {
            "ARI_SOURCE": "https://github.com/example/ari.git",
            "ARI_REF": "v1",
            "ARI_COMMIT": "",
        }
        with mock.patch.dict(os.environ, environment, clear=False), mock.patch.object(
            subprocess, "run", side_effect=run
        ), mock.patch("urllib.request.urlopen", side_effect=urlopen), mock.patch.object(
            sys, "argv", ["-", "--help"]
        ):
            with self.assertRaisesRegex(SystemExit, "0"):
                exec(compile(bootstrap, "install.sh bootstrap", "exec"), {"__name__": "__main__"})

        self.assertTrue(fetched)
        self.assertTrue(all(f"/{commit}/" in url for url in fetched), fetched)
        self.assertTrue(all(tag_object not in url for url in fetched), fetched)

    def test_manifest_digest_mismatch_and_source_symlink_escape_fail_closed(self) -> None:
        skill = self.source / "SKILL.md"
        skill.write_text(skill.read_text() + "tampered")
        mismatch = self.run_installer(
            "install", "--source", str(self.source), "--dest", str(self.base / "mismatch"), ok=False
        )
        self.assertIn("digest mismatch", mismatch.stderr)

        shutil.rmtree(self.source)
        self._copy_payload_source(self.source)
        outside = self.base / "outside.txt"
        outside.write_bytes((self.source / "SKILL.md").read_bytes())
        (self.source / "SKILL.md").unlink()
        (self.source / "SKILL.md").symlink_to(outside)
        escaped = self.run_installer(
            "install", "--source", str(self.source), "--dest", str(self.base / "escape"), ok=False
        )
        self.assertIn("symlink", escaped.stderr)

    def test_concurrent_lock_refuses_second_transaction(self) -> None:
        lock = self.state / "ari" / "install.lock"
        lock.parent.mkdir(parents=True)
        with lock.open("a+b") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = self.run_installer(
                "install", "--source", str(self.source), "--dest", str(self.base / "locked"), ok=False
            )
            self.assertIn("another ARI installer transaction", result.stderr)

    def test_python_version_gate_runs_before_bundled_helper(self) -> None:
        fake_bin = self.base / "fake-python-bin"
        fake_bin.mkdir()
        fake_python = fake_bin / "python3"
        fake_python.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        fake_python.chmod(0o700)
        environment = dict(self.env)
        environment["PATH"] = f"{fake_bin}{os.pathsep}{environment.get('PATH', '')}"

        result = subprocess.run(
            [str(self.source / "install.sh"), "status"],
            cwd=self.source,
            env=environment,
            capture_output=True,
            text=True,
            timeout=10,
        )

        self.assertEqual(result.returncode, 2)
        self.assertIn("Python 3.9 or newer is required", result.stderr)


if __name__ == "__main__":
    unittest.main()
