import json
import tempfile
import unittest
from pathlib import Path

import importlib.util


SCRIPT = Path(__file__).with_name("verify-published-release-run.py")
SPEC = importlib.util.spec_from_file_location("verify_published_release_run", SCRIPT)
verify_published_release_run = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify_published_release_run)


TAG = "v1.1.0"
REVISION = "a" * 40


def record() -> dict:
    return {
        "workflowName": "Release qualification",
        "headSha": REVISION,
        "event": "workflow_dispatch",
        "status": "completed",
        "conclusion": "success",
        "headBranch": TAG,
        "jobs": [{"name": "publish", "conclusion": "success"}],
    }


class VerifyPublishedReleaseRunTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "run.json"

    def tearDown(self) -> None:
        self.temp.cleanup()

    def write(self, value: dict) -> None:
        self.path.write_text(json.dumps(value), encoding="utf-8")

    def test_accepts_exact_successful_publish_run(self) -> None:
        self.write(record())
        verify_published_release_run.verify(self.path, TAG, REVISION)

    def test_rejects_successful_qualification_run_without_publish_job(self) -> None:
        value = record()
        value["jobs"] = [{"name": "native-qualification", "conclusion": "success"}]
        self.write(value)
        with self.assertRaisesRegex(ValueError, "no single successful publish job"):
            verify_published_release_run.verify(self.path, TAG, REVISION)

    def test_rejects_failed_or_duplicate_publish_jobs(self) -> None:
        for jobs in (
            [{"name": "publish", "conclusion": "failure"}],
            [{"name": "publish", "conclusion": "success"}, {"name": "publish", "conclusion": "success"}],
        ):
            value = record()
            value["jobs"] = jobs
            self.write(value)
            with self.assertRaisesRegex(ValueError, "no single successful publish job"):
                verify_published_release_run.verify(self.path, TAG, REVISION)

    def test_rejects_prerelease_or_mismatched_revision(self) -> None:
        self.write(record())
        with self.assertRaisesRegex(ValueError, "stable semantic-version"):
            verify_published_release_run.verify(self.path, "v1.1.0-rc.1", REVISION)
        with self.assertRaisesRegex(ValueError, "identity, result"):
            verify_published_release_run.verify(self.path, TAG, "b" * 40)


if __name__ == "__main__":
    unittest.main()
