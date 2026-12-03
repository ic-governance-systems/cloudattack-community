"""Tests for binding saved container images and SBOMs to qualification evidence."""
import hashlib
import importlib.util
import io
import json
import tarfile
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
            executable = f"qualified executable {architecture}".encode()
            image_reference = f"cloudattack:qualified-{architecture}"
            config = {"architecture": architecture, "os": "linux", "config": {
                "Labels": {
                    "org.opencontainers.image.version": "1.1.0-rc.1",
                    "org.opencontainers.image.revision": REVISION,
                    "org.opencontainers.image.licenses": CLOUDATTACK_LICENSE,
                },
                "Entrypoint": ["/cloudattack"], "User": "65532:65532",
            }}
            config_bytes = json.dumps(config, separators=(",", ":"), sort_keys=True).encode()
            image_id = "sha256:" + hashlib.sha256(config_bytes).hexdigest()
            config_path = f"blobs/sha256/{image_id.removeprefix('sha256:')}"
            layer_buffer = io.BytesIO()
            with tarfile.open(fileobj=layer_buffer, mode="w") as layer:
                member = tarfile.TarInfo("cloudattack")
                member.size = len(executable)
                member.mode = 0o555
                layer.addfile(member, io.BytesIO(executable))
            layer_bytes = layer_buffer.getvalue()
            manifest_bytes = json.dumps([{
                "Config": config_path,
                "RepoTags": [image_reference],
                "Layers": ["layer.tar"],
            }], separators=(",", ":")).encode()
            with tarfile.open(archive, mode="w") as image:
                for name, content in (("manifest.json", manifest_bytes), (config_path, config_bytes), ("layer.tar", layer_bytes)):
                    member = tarfile.TarInfo(name)
                    member.size = len(content)
                    image.addfile(member, io.BytesIO(content))
            raw_sbom = self.directory / raw_sbom_name
            app_id = "SPDXRef-App"
            yaml_id = "SPDXRef-Yaml"
            stdlib_id = "SPDXRef-Stdlib"
            container_id = "SPDXRef-Image"
            file_id = "SPDXRef-Executable"
            file_hash = hashlib.sha256(executable).hexdigest()
            packages = [
                {"name": "cloudattack-community", "SPDXID": app_id, "versionInfo": "v1.1.0-rc.1", "licenseDeclared": "NOASSERTION", "licenseConcluded": "NOASSERTION", "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceLocator": "pkg:golang/cloudattack-community@v1.1.0-rc.1", "referenceType": "purl"}]},
                {"name": "gopkg.in/yaml.v3", "SPDXID": yaml_id, "versionInfo": "v3.0.1", "licenseDeclared": "NOASSERTION", "licenseConcluded": "NOASSERTION"},
                {"name": "stdlib", "SPDXID": stdlib_id, "versionInfo": "go1.26.11", "licenseDeclared": "BSD-3-Clause", "licenseConcluded": "NOASSERTION"},
                {"name": "cloudattack", "SPDXID": container_id, "versionInfo": "qualification", "primaryPackagePurpose": "CONTAINER", "licenseDeclared": "NOASSERTION", "licenseConcluded": "NOASSERTION", "checksums": [{"algorithm": "SHA256", "checksumValue": image_id.removeprefix("sha256:")}], "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceLocator": f"pkg:oci/cloudattack@sha256%3A{image_id.removeprefix('sha256:')}?arch={architecture}&tag=qualification", "referenceType": "purl"}]},
            ]
            relationships = [
                {"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": container_id, "relationshipType": "DESCRIBES"},
                {"spdxElementId": container_id, "relatedSpdxElement": app_id, "relationshipType": "CONTAINS"},
                {"spdxElementId": container_id, "relatedSpdxElement": yaml_id, "relationshipType": "CONTAINS"},
                {"spdxElementId": container_id, "relatedSpdxElement": stdlib_id, "relationshipType": "CONTAINS"},
                {"spdxElementId": app_id, "relatedSpdxElement": file_id, "relationshipType": "OTHER", "comment": "evident-by: binary file"},
            ]
            raw_doc = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "cloudattack", "creationInfo": {"creators": ["Organization: Anchore, Inc", "Tool: syft-1.57.2"]}, "packages": packages, "relationships": relationships, "files": [{"SPDXID": file_id, "fileName": "cloudattack", "checksums": [{"algorithm": "SHA256", "checksumValue": file_hash}]}]}
            raw_sbom.write_text(json.dumps(raw_doc), encoding="utf-8")
            raw_digest = hashlib.sha256(raw_sbom.read_bytes()).hexdigest()
            archive_digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            reviewed_packages = json.loads(json.dumps(packages))
            reviewed_packages[0]["licenseDeclared"] = CLOUDATTACK_LICENSE
            reviewed_packages[0]["licenseConcluded"] = CLOUDATTACK_LICENSE
            reviewed_packages[1]["licenseDeclared"] = YAML_LICENSE
            reviewed_packages[1]["licenseConcluded"] = YAML_LICENSE
            reviewed_packages[2]["licenseConcluded"] = GO_LICENSE
            sbom_doc = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "cloudattack", "creationInfo": {"creators": ["Organization: Anchore, Inc", "Tool: syft-1.57.2"]}, "packages": reviewed_packages, "relationships": relationships, "files": raw_doc["files"], "hasExtractedLicensingInfos": [{"licenseId": CLOUDATTACK_LICENSE, "extractedText": Path("LICENSE").read_text(encoding="utf-8")}], "annotations": [{"comment": f"{REVISION} {image_id} {archive_digest} {raw_digest}"}]}
            sbom.write_text(json.dumps(sbom_doc), encoding="utf-8")
            record = {
                "schema_version": 1,
                "release_tag": TAG,
                "source_revision": REVISION,
                "platform": f"linux/{architecture}",
                "image_reference": image_reference,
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

    def test_rejects_enriched_sbom_that_rewrites_scanner_container_identity(self) -> None:
        sbom_path = self.directory / "image-sbom-amd64.spdx.json"
        document = json.loads(sbom_path.read_text(encoding="utf-8"))
        package = next(item for item in document["packages"] if item["name"] == "cloudattack")
        altered = "d" * 64
        package["checksums"][0]["checksumValue"] = altered
        package["externalRefs"][0]["referenceLocator"] = f"pkg:oci/cloudattack@sha256%3A{altered}?arch=amd64&tag=qualification"
        sbom_path.write_text(json.dumps(document), encoding="utf-8")
        record_path = self.directory / "container-image-amd64.json"
        record = json.loads(record_path.read_text(encoding="utf-8"))
        record["sbom_sha256"] = hashlib.sha256(sbom_path.read_bytes()).hexdigest()
        record_path.write_text(json.dumps(record), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "changed scanner container identity"):
            MODULE.verify(self.directory, TAG, REVISION)


if __name__ == "__main__":
    unittest.main()
