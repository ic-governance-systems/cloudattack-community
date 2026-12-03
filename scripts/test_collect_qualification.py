"""Tests for collecting complete, source-bound release evidence."""
import json
import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("collect-qualification.py")
VERSION = "1.1.0-rc.1"
REVISION = "a" * 40
PLATFORMS = (("linux", "amd64"), ("linux", "arm64"), ("windows", "amd64"), ("darwin", "amd64"), ("darwin", "arm64"))
PLATFORM_CHECKS = ("version_command", "safe_fixture", "report_only_mode", "new_or_changed_mode", "all_mode", "sarif_output", "incomplete_analysis", "invalid_input", "report_privacy", "license_notices", "deterministic_output", "exit_status_contract")
ACTION_CHECKS = ("safe_input", "policy_block", "report_only", "baseline", "exception", "expired_exception", "incomplete_analysis", "scanner_error", "invalid_configuration", "missing_binary_rejection", "incompatible_binary_rejection")


class QualificationCollectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="cloudattack-qualification-test-")
        self.root = Path(self.temp.name)
        self.dist = self.root / "dist"
        self.evidence = self.root / "evidence"
        self.dist.mkdir()
        self.evidence.mkdir()
        (self.dist / "release-manifest.json").write_text(json.dumps({"version": VERSION, "source_revision": REVISION}), encoding="utf-8")
        for os_name, arch in PLATFORMS:
            record = {
                "schema_version": 1,
                "operating_system": os_name,
                "architecture": arch,
                "engine_version": VERSION,
                "source_revision": REVISION,
                "execution": "native",
                **{name: "passed" for name in PLATFORM_CHECKS},
            }
            (self.evidence / f"qualification-{os_name}-{arch}.json").write_text(json.dumps(record), encoding="utf-8")
        action = {
            "schema_version": 1,
            "integration": "github-action",
            "status": "passed",
            "engine_version": VERSION,
            "source_revision": REVISION,
            "checks": {name: "passed" for name in ACTION_CHECKS},
        }
        self.action_path = self.root / "action-qualification.json"
        self.action_path.write_text(json.dumps(action), encoding="utf-8")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def run_collector(self) -> subprocess.CompletedProcess:
        return subprocess.run([
            sys.executable, str(SCRIPT), "--dist", str(self.dist), "--evidence", str(self.evidence),
            "--action-evidence", str(self.action_path), "--version", VERSION, "--revision", REVISION,
        ], capture_output=True, text=True, check=False)

    def test_collects_native_and_action_evidence(self) -> None:
        result = self.run_collector()
        self.assertEqual(result.returncode, 0, result.stderr)
        output = json.loads((self.dist / "qualification-results.json").read_text(encoding="utf-8"))
        self.assertEqual(output["qualification"], "passed")
        self.assertEqual(output["integrations"][0]["integration"], "github-action")
        manifest = json.loads((self.dist / "release-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["qualification_results_sha256"], hashlib.sha256((self.dist / "qualification-results.json").read_bytes()).hexdigest())

    def test_rejects_incomplete_action_evidence(self) -> None:
        action = json.loads(self.action_path.read_text(encoding="utf-8"))
        action["checks"].pop("policy_block")
        self.action_path.write_text(json.dumps(action), encoding="utf-8")
        result = self.run_collector()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("GitHub Action qualification evidence is incomplete", result.stderr)


if __name__ == "__main__":
    unittest.main()
