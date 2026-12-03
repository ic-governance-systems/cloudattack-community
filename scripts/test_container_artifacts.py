"""Tests for binding saved container images and SBOMs to qualification evidence."""
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("verify-container-artifacts.py")
SPEC = importlib.util.spec_from_file_location("verify_container_artifacts", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

TAG = "v1.1.0-rc.1"
REVISION = "a" * 40


class ContainerArtifactVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="cloudattack-container-test-")
        self.directory = Path(self.temp.name)
        for architecture in MODULE.ARCHITECTURES:
            archive_name = f"cloudattack-image-{architecture}.tar"
            sbom_name = f"image-sbom-{architecture}.spdx.json"
            archive = self.directory / archive_name
            sbom = self.directory / sbom_name
            archive.write_bytes(f"synthetic image archive {architecture}".encode())
            sbom.write_text('{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT"}\n', encoding="utf-8")
            record = {
                "schema_version": 1,
                "release_tag": TAG,
                "source_revision": REVISION,
                "platform": f"linux/{architecture}",
                "image_reference": f"cloudattack:qualified-{architecture}",
                "image_id": "sha256:" + ("b" if architecture == "amd64" else "c") * 64,
                "image_archive": archive_name,
                "image_archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
                "sbom_file": sbom_name,
                "sbom_sha256": hashlib.sha256(sbom.read_bytes()).hexdigest(),
            }
            (self.directory / f"container-image-{architecture}.json").write_text(json.dumps(record), encoding="utf-8")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_accepts_matching_amd64_and_arm64_evidence(self) -> None:
        result = MODULE.verify(self.directory, TAG, REVISION)
        self.assertEqual(set(result), {"amd64", "arm64"})

    def test_rejects_changed_saved_image(self) -> None:
        (self.directory / "cloudattack-image-amd64.tar").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "saved image digest mismatch"):
            MODULE.verify(self.directory, TAG, REVISION)

    def test_rejects_source_revision_mismatch(self) -> None:
        with self.assertRaisesRegex(ValueError, "identity is inconsistent"):
            MODULE.verify(self.directory, TAG, "d" * 40)


if __name__ == "__main__":
    unittest.main()
