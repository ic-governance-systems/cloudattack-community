"""Tests for binding saved container images and SBOMs to qualification evidence."""
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from enrich_runtime_sbom import CLOUDATTACK_LICENSE, GO_LICENSE, YAML_LICENSE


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
            raw_sbom_name = f"image-sbom-{architecture}.raw.spdx.json"
            archive = self.directory / archive_name
            sbom = self.directory / sbom_name
            archive.write_bytes(f"synthetic image archive {architecture}".encode())
            image_id = "sha256:" + ("b" if architecture == "amd64" else "c") * 64
            raw_sbom = self.directory / raw_sbom_name
            raw_doc = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "packages": [
                {"name": "cloudattack-community", "versionInfo": "v1.1.0-rc.1"},
                {"name": "gopkg.in/yaml.v3", "versionInfo": "v3.0.1"},
                {"name": "stdlib", "versionInfo": "go1.26.11"},
            ]}
            raw_sbom.write_text(json.dumps(raw_doc), encoding="utf-8")
            raw_digest = hashlib.sha256(raw_sbom.read_bytes()).hexdigest()
            archive_digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            sbom_doc = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "packages": [
                {"name": "cloudattack-community", "versionInfo": "v1.1.0-rc.1", "licenseDeclared": CLOUDATTACK_LICENSE, "licenseConcluded": CLOUDATTACK_LICENSE},
                {"name": "gopkg.in/yaml.v3", "versionInfo": "v3.0.1", "licenseDeclared": YAML_LICENSE, "licenseConcluded": YAML_LICENSE},
                {"name": "stdlib", "versionInfo": "go1.26.11", "licenseDeclared": GO_LICENSE, "licenseConcluded": GO_LICENSE},
            ], "hasExtractedLicensingInfos": [{"licenseId": CLOUDATTACK_LICENSE, "extractedText": Path("LICENSE").read_text(encoding="utf-8")}], "annotations": [{"comment": f"{REVISION} {image_id} {archive_digest} {raw_digest}"}]}
            sbom.write_text(json.dumps(sbom_doc), encoding="utf-8")
            record = {
                "schema_version": 1,
                "release_tag": TAG,
                "source_revision": REVISION,
                "platform": f"linux/{architecture}",
                "image_reference": f"cloudattack:qualified-{architecture}",
                "image_id": image_id,
                "image_archive": archive_name,
                "image_archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
                "sbom_file": sbom_name,
                "sbom_sha256": hashlib.sha256(sbom.read_bytes()).hexdigest(),
                "raw_sbom_file": raw_sbom_name,
                "raw_sbom_sha256": raw_digest,
                "license_spdx_id": CLOUDATTACK_LICENSE,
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
