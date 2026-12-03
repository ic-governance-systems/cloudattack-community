"""Tests for validating release workflow run provenance before artifact reuse."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("verify-release-run.py")
SPEC = importlib.util.spec_from_file_location("verify_release_run", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

TAG = "v1.1.0-rc.1"
REVISION = "a" * 40


class ReleaseRunVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="cloudattack-run-test-")
        self.path = Path(self.temp.name) / "run.json"
        self.record = {
            "workflowName": "Release qualification",
            "headSha": REVISION,
            "event": "workflow_dispatch",
            "status": "completed",
            "conclusion": "success",
            "headBranch": TAG,
        }
        self.write()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def write(self) -> None:
        self.path.write_text(json.dumps(self.record), encoding="utf-8")

    def test_accepts_successful_exact_tag_run(self) -> None:
        MODULE.verify(self.path, TAG, REVISION)

    def test_rejects_untrusted_workflow_name(self) -> None:
        self.record["workflowName"] = "Other workflow"
        self.write()
        with self.assertRaisesRegex(ValueError, "identity"):
            MODULE.verify(self.path, TAG, REVISION)

    def test_rejects_failed_run(self) -> None:
        self.record["conclusion"] = "failure"
        self.write()
        with self.assertRaisesRegex(ValueError, "identity"):
            MODULE.verify(self.path, TAG, REVISION)

    def test_rejects_wrong_source_revision(self) -> None:
        with self.assertRaisesRegex(ValueError, "identity"):
            MODULE.verify(self.path, TAG, "d" * 40)


if __name__ == "__main__":
    unittest.main()
