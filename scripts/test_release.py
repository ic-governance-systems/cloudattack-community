"""Tests for verification of versioned and natively qualified release assets."""

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from release_assets import INTERNAL_BUILD_FILES, write_checksums


VERIFY = Path(__file__).with_name("verify-release.py")
VERSION = "1.2.3"
REVISION = "a" * 40
PLATFORMS = [
    ("linux", "amd64", "tar.gz"),
    ("linux", "arm64", "tar.gz"),
    ("windows", "amd64", "zip"),
    ("darwin", "amd64", "tar.gz"),
    ("darwin", "arm64", "tar.gz"),
]
CHECKS = ("version_command", "safe_fixture", "report_only_mode", "new_or_changed_mode", "all_mode", "sarif_output", "incomplete_analysis", "invalid_input", "report_privacy", "license_notices", "deterministic_output", "exit_status_contract")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ReleaseVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="cloudattack-release-test-")
        self.dist = Path(self.temp.name)
        self.platform_evidence = []
        artifacts = []
        for os_name, arch, suffix in PLATFORMS:
            archive_name = f"cloudattack_{VERSION}_{os_name}_{arch}.{suffix}"
            sbom_name = archive_name + ".sbom.spdx.json"
            (self.dist / archive_name).write_bytes((archive_name + " binary fixture").encode())
            (self.dist / sbom_name).write_text('{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT"}\n', encoding="utf-8")
            artifacts.append({
                "filename": archive_name,
                "operating_system": os_name,
                "architecture": arch,
                "sha256": sha256(self.dist / archive_name),
                "build_revision": REVISION,
                "license_file": "LICENSE",
                "third_party_notices_file": "THIRD_PARTY_NOTICES.md",
                "third_party_notices_sha256": "notice-fixture-digest",
                "sbom_filename": sbom_name,
                "sbom_sha256": sha256(self.dist / sbom_name),
            })
            self.platform_evidence.append({
                "operating_system": os_name,
                "architecture": arch,
                "execution": "native",
                **{key: "passed" for key in CHECKS},
            })

        self.qualification = {
            "schema_version": 1,
            "engine_version": VERSION,
            "source_revision": REVISION,
            "qualification": "passed",
            "platforms": self.platform_evidence,
            "integrations": [{
                "schema_version": 1,
                "integration": "github-action",
                "status": "passed",
                "engine_version": VERSION,
                "source_revision": REVISION,
                "checks": {key: "passed" for key in ("safe_input", "policy_block", "report_only", "baseline", "exception", "expired_exception", "incomplete_analysis", "scanner_error", "invalid_configuration", "missing_binary_rejection", "incompatible_binary_rejection")},
            }],
        }
        self.write_json("qualification-results.json", self.qualification)
        self.write_json("compatibility.json", {"engine_version": VERSION, "source_revision": REVISION})
        self.write_json("release-manifest.json", {
            "version": VERSION,
            "source_revision": REVISION,
            "license_file": "LICENSE",
            "third_party_notices": "THIRD_PARTY_NOTICES.md",
            "third_party_notices_sha256": "notice-fixture-digest",
            "qualification_results": "qualification-results.json",
            "qualification_results_sha256": sha256(self.dist / "qualification-results.json"),
            "artifacts": artifacts,
        })
        for name in ("README.md", "LICENSE", "THIRD_PARTY_NOTICES.md", "installation.md", "offline-install.md", "verification.md", "CHANGELOG.md"):
            (self.dist / name).write_text("fixture\n", encoding="utf-8")
        notice_digest = sha256(self.dist / "THIRD_PARTY_NOTICES.md")
        manifest = json.loads((self.dist / "release-manifest.json").read_text(encoding="utf-8"))
        manifest["third_party_notices_sha256"] = notice_digest
        for item in manifest["artifacts"]:
            item["third_party_notices_sha256"] = notice_digest
        self.write_json("release-manifest.json", manifest)
        for name in INTERNAL_BUILD_FILES:
            (self.dist / name).write_text("internal GoReleaser metadata\n", encoding="utf-8")
        self.write_checksums()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def write_json(self, name: str, document: dict) -> None:
        (self.dist / name).write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    def write_checksums(self) -> None:
        write_checksums(self.dist)

    def run_verifier(self, require_qualified: bool = True) -> subprocess.CompletedProcess:
        args = [sys.executable, str(VERIFY), "--dist", str(self.dist), "--version", VERSION, "--revision", REVISION]
        if require_qualified:
            args.append("--require-qualified")
        return subprocess.run(args, capture_output=True, text=True, check=False)

    def test_accepts_complete_qualified_release(self) -> None:
        result = self.run_verifier()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("checksums and manifests are consistent", result.stdout)

    def test_rejects_failed_native_check_even_with_updated_digest(self) -> None:
        self.platform_evidence[0]["report_privacy"] = "failed"
        self.write_json("qualification-results.json", self.qualification)
        manifest = json.loads((self.dist / "release-manifest.json").read_text(encoding="utf-8"))
        manifest["qualification_results_sha256"] = sha256(self.dist / "qualification-results.json")
        self.write_json("release-manifest.json", manifest)
        self.write_checksums()
        result = self.run_verifier()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("qualification evidence is incomplete", result.stderr)

    def test_rejects_release_without_qualification_evidence(self) -> None:
        (self.dist / "qualification-results.json").unlink()
        manifest = json.loads((self.dist / "release-manifest.json").read_text(encoding="utf-8"))
        manifest.pop("qualification_results_sha256")
        self.write_json("release-manifest.json", manifest)
        self.write_checksums()
        result = self.run_verifier()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no integrated qualification evidence", result.stderr)

    def test_rejects_unpublished_build_metadata_in_public_checksums(self) -> None:
        checksum_file = self.dist / "checksums.txt"
        with checksum_file.open("a", encoding="ascii") as checksums:
            metadata = self.dist / "config.yaml"
            checksums.write(f"{sha256(metadata)}  {metadata.name}\n")
        result = self.run_verifier()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unpublished GoReleaser build metadata", result.stderr)

    def test_rejects_missing_third_party_notice(self) -> None:
        (self.dist / "THIRD_PARTY_NOTICES.md").unlink()
        result = self.run_verifier()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("THIRD_PARTY_NOTICES.md", result.stderr)

    def test_rejects_non_spdx_release_sbom(self) -> None:
        manifest = json.loads((self.dist / "release-manifest.json").read_text(encoding="utf-8"))
        sbom = self.dist / manifest["artifacts"][0]["sbom_filename"]
        sbom.write_text('{"spdxVersion":"SPDX-2.3"}\n', encoding="utf-8")
        manifest["artifacts"][0]["sbom_sha256"] = sha256(sbom)
        self.write_json("release-manifest.json", manifest)
        self.write_checksums()
        result = self.run_verifier()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("valid SPDX 2.3 document", result.stderr)


if __name__ == "__main__":
    unittest.main()
