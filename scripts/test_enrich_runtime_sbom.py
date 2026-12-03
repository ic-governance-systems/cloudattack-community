"""Tests for traceable runtime SBOM licence enrichment."""
import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from enrich_runtime_sbom import (
    CLOUDATTACK_LICENSE,
    GO_LICENSE,
    YAML_LICENSE,
    enrich,
)

RC4_SYFT_CONTAINER_DIGEST = "c34080303c450187ef0e9fe29475c17987c7f647778339ebab74541f043b58fd"


class RuntimeSbomEnrichmentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="cloudattack-sbom-test-")
        self.directory = Path(self.temp.name)
        self.raw = self.directory / "raw.spdx.json"
        self.output = self.directory / "reviewed.spdx.json"
        self.license = self.directory / "LICENSE"
        self.archive = self.directory / "archive.tar.gz"
        self.binary = self.directory / "cloudattack"
        self.image_identity = self.directory / "container-identity.json"
        self.license.write_text("custom community terms\n", encoding="utf-8")
        self.archive.write_bytes(b"qualified archive")
        self.binary.write_bytes(b"exact qualified cloudattack executable")
        self.document = {
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "documentNamespace": "https://example.invalid/spdx/test",
            "creationInfo": {"created": "2026-12-03T00:00:00Z", "creators": ["Tool: syft-1.57.2"]},
            "packages": [
                {"name": "cloudattack-community", "SPDXID": "SPDXRef-App", "versionInfo": "v1.1.0-rc.4", "licenseDeclared": "NOASSERTION", "licenseConcluded": "NOASSERTION"},
                {"name": "gopkg.in/yaml.v3", "SPDXID": "SPDXRef-Yaml", "versionInfo": "v3.0.1", "licenseDeclared": "NOASSERTION", "licenseConcluded": "NOASSERTION"},
                {"name": "stdlib", "SPDXID": "SPDXRef-Stdlib", "versionInfo": "go1.26.11", "licenseDeclared": "BSD-3-Clause", "licenseConcluded": "NOASSERTION"},
            ],
        }
        self.write_raw()

    def prepare_container_sbom(self, *, app_version="v1.1.0-rc.4", revision="a" * 40):
        self.image_reference = "cloudattack:qualified-amd64"
        self.architecture = "amd64"
        config = {
            "architecture": self.architecture,
            "os": "linux",
            "config": {
                "Labels": {
                    "org.opencontainers.image.version": "1.1.0-rc.4",
                    "org.opencontainers.image.revision": revision,
                    "org.opencontainers.image.licenses": CLOUDATTACK_LICENSE,
                },
                "Entrypoint": ["/cloudattack"],
                "User": "65532:65532",
            },
        }
        config_bytes = json.dumps(config, separators=(",", ":"), sort_keys=True).encode()
        config_hex = hashlib.sha256(config_bytes).hexdigest()
        config_path = f"blobs/sha256/{config_hex}"
        layer_buffer = io.BytesIO()
        with tarfile.open(fileobj=layer_buffer, mode="w") as layer:
            binary_info = tarfile.TarInfo("cloudattack")
            binary_info.size = self.binary.stat().st_size
            binary_info.mode = 0o555
            layer.addfile(binary_info, io.BytesIO(self.binary.read_bytes()))
        layer_bytes = layer_buffer.getvalue()
        manifest_bytes = json.dumps([{
            "Config": config_path,
            "RepoTags": [self.image_reference],
            "Layers": ["layer.tar"],
        }], separators=(",", ":")).encode()
        with tarfile.open(self.archive, mode="w") as image:
            for name, content in (("manifest.json", manifest_bytes), (config_path, config_bytes), ("layer.tar", layer_bytes)):
                info = tarfile.TarInfo(name)
                info.size = len(content)
                image.addfile(info, io.BytesIO(content))
        self.image_digest = f"sha256:{config_hex}"
        descriptor_digest = "sha256:" + "b" * 64
        executable_digest = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        self.image_identity.write_text(json.dumps({
            "schema_version": 1,
            "image_reference": self.image_reference,
            "platform": f"linux/{self.architecture}",
            "config_digest": self.image_digest,
            "output_descriptor": {"digest": descriptor_digest, "media_type": "application/vnd.oci.image.manifest.v1+json"},
            "docker_image_id_kind": "config",
            "docker_image_id": self.image_digest,
            "runtime_image_digests": [self.image_digest, descriptor_digest],
            "archive": {"config_digest": self.image_digest, "os": "linux", "architecture": self.architecture, "executable_sha256": executable_digest},
        }), encoding="utf-8")
        self.document["packages"][0]["versionInfo"] = app_version
        self.document["packages"][0]["externalRefs"] = [{
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceLocator": f"pkg:golang/cloudattack-community@{app_version}",
            "referenceType": "purl",
        }]
        self.document["packages"].append({
            "name": "cloudattack",
            "SPDXID": "SPDXRef-DocumentRoot-Image-cloudattack",
            "versionInfo": "qualified-amd64",
            "primaryPackagePurpose": "CONTAINER",
            "licenseDeclared": "NOASSERTION",
            "licenseConcluded": "NOASSERTION",
            "checksums": [{"algorithm": "SHA256", "checksumValue": RC4_SYFT_CONTAINER_DIGEST}],
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceLocator": f"pkg:oci/cloudattack@sha256%3A{RC4_SYFT_CONTAINER_DIGEST}?arch=amd64&tag=qualified-amd64",
                "referenceType": "purl",
            }],
        })
        self.document["files"] = [{
            "SPDXID": "SPDXRef-File-cloudattack",
            "fileName": "cloudattack",
            "checksums": [{"algorithm": "SHA256", "checksumValue": hashlib.sha256(self.binary.read_bytes()).hexdigest()}],
        }]
        self.document["relationships"] = [
            {"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-DocumentRoot-Image-cloudattack", "relationshipType": "DESCRIBES"},
            {"spdxElementId": "SPDXRef-DocumentRoot-Image-cloudattack", "relatedSpdxElement": "SPDXRef-App", "relationshipType": "CONTAINS"},
            {"spdxElementId": "SPDXRef-DocumentRoot-Image-cloudattack", "relatedSpdxElement": "SPDXRef-Yaml", "relationshipType": "CONTAINS"},
            {"spdxElementId": "SPDXRef-DocumentRoot-Image-cloudattack", "relatedSpdxElement": "SPDXRef-Stdlib", "relationshipType": "CONTAINS"},
            {"spdxElementId": "SPDXRef-App", "relatedSpdxElement": "SPDXRef-File-cloudattack", "relationshipType": "OTHER", "comment": "evident-by: package file"},
        ]
        self.write_raw()

    def enrich_container(self):
        return enrich(
            self.raw,
            self.output,
            self.license,
            self.archive,
            "1.1.0-rc.4",
            "a" * 40,
            "1.26.11",
            self.image_digest,
            self.image_reference,
            self.architecture,
            self.binary,
            self.image_identity,
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def write_raw(self) -> None:
        self.raw.write_text(json.dumps(self.document, sort_keys=True) + "\n", encoding="utf-8")

    def test_preserves_raw_sbom_and_binds_reviewed_licences(self) -> None:
        original = self.raw.read_bytes()
        revision = "a" * 40
        evidence = enrich(self.raw, self.output, self.license, self.archive, "1.1.0-rc.4", revision, "1.26.11")
        reviewed = json.loads(self.output.read_text(encoding="utf-8"))
        packages = {item["name"]: item for item in reviewed["packages"]}
        self.assertEqual(self.raw.read_bytes(), original)
        self.assertEqual(evidence["raw_sbom_sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(packages["cloudattack-community"]["licenseConcluded"], CLOUDATTACK_LICENSE)
        self.assertEqual(packages["gopkg.in/yaml.v3"]["licenseDeclared"], YAML_LICENSE)
        self.assertEqual(packages["stdlib"]["licenseConcluded"], GO_LICENSE)
        reference = reviewed["hasExtractedLicensingInfos"][0]
        self.assertEqual(reference["licenseId"], CLOUDATTACK_LICENSE)
        self.assertEqual(reference["extractedText"], self.license.read_text(encoding="utf-8"))
        self.assertIn(revision, reviewed["annotations"][0]["comment"])
        self.assertIn(evidence["artifact_sha256"], reviewed["annotations"][0]["comment"])
        self.assertIn(evidence["raw_sbom_sha256"], reviewed["annotations"][0]["comment"])

    def test_rejects_dirty_build_version(self) -> None:
        self.document["packages"][0]["versionInfo"] += "+dirty"
        self.write_raw()
        with self.assertRaisesRegex(ValueError, "dirty"):
            enrich(self.raw, self.output, self.license, self.archive, "1.1.0-rc.4", "a" * 40, "1.26.11")

    def test_rejects_unexpected_runtime_dependency_version(self) -> None:
        self.document["packages"][1]["versionInfo"] = "v3.0.2"
        self.write_raw()
        with self.assertRaisesRegex(ValueError, "yaml.v3 version"):
            enrich(self.raw, self.output, self.license, self.archive, "1.1.0-rc.4", "a" * 40, "1.26.11")

    def test_maps_native_scanner_cpe_alias_to_verified_application(self) -> None:
        self.document["packages"].append({
            "name": "cloudattack", "SPDXID": "SPDXRef-AppAlias", "versionInfo": "UNKNOWN",
            "licenseDeclared": "NOASSERTION", "licenseConcluded": "NOASSERTION",
        })
        self.write_raw()
        enrich(self.raw, self.output, self.license, self.archive, "1.1.0-rc.4", "a" * 40, "1.26.11")
        reviewed = json.loads(self.output.read_text(encoding="utf-8"))
        alias = next(item for item in reviewed["packages"] if item["name"] == "cloudattack")
        self.assertEqual(alias["versionInfo"], "v1.1.0-rc.4")
        self.assertEqual(alias["licenseDeclared"], CLOUDATTACK_LICENSE)
        self.assertEqual(alias["licenseConcluded"], CLOUDATTACK_LICENSE)
        self.assertIn("CPE-derived cloudattack package alias", reviewed["annotations"][0]["comment"])

    def test_rejects_alias_with_unexpected_version(self) -> None:
        self.document["packages"].append({"name": "cloudattack", "SPDXID": "SPDXRef-AppAlias", "versionInfo": "v9.9.9"})
        self.write_raw()
        with self.assertRaisesRegex(ValueError, "alias has an unexpected version"):
            enrich(self.raw, self.output, self.license, self.archive, "1.1.0-rc.4", "a" * 40, "1.26.11")

    def test_accepts_actual_syft_container_root_package_and_preserves_its_identity(self) -> None:
        self.prepare_container_sbom()
        original = self.raw.read_bytes()
        evidence = self.enrich_container()
        reviewed = json.loads(self.output.read_text(encoding="utf-8"))
        container = next(item for item in reviewed["packages"] if item["name"] == "cloudattack")
        app = next(item for item in reviewed["packages"] if item["name"] == "cloudattack-community")
        self.assertEqual(self.raw.read_bytes(), original)
        self.assertEqual(container["versionInfo"], "qualified-amd64")
        self.assertEqual(container["primaryPackagePurpose"], "CONTAINER")
        self.assertEqual(container["licenseDeclared"], "NOASSERTION")
        self.assertEqual(app["versionInfo"], "v1.1.0-rc.4")
        self.assertEqual(evidence["container_identity"]["syft_root_package_checksum"], f"sha256:{RC4_SYFT_CONTAINER_DIGEST}")
        comment = reviewed["annotations"][0]["comment"]
        self.assertIn(f"Docker image ID: {self.image_digest} (type config)", comment)
        self.assertIn(evidence["container_identity"]["output_descriptor_digest"], comment)
        self.assertIn("scanner's OCI container root package identity was retained as a Syft-specific checksum", reviewed["annotations"][0]["comment"])

    def test_rejects_mismatched_typed_docker_image_id(self) -> None:
        self.prepare_container_sbom()
        identity = json.loads(self.image_identity.read_text(encoding="utf-8"))
        identity["docker_image_id"] = "sha256:" + "f" * 64
        self.image_identity.write_text(json.dumps(identity), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "image identity does not match"):
            self.enrich_container()

    def test_rejects_wrong_application_version_in_container_sbom(self) -> None:
        self.prepare_container_sbom(app_version="v9.9.9")
        with self.assertRaisesRegex(ValueError, "application version is missing, dirty, or inconsistent"):
            self.enrich_container()

    def test_rejects_wrong_image_identity(self) -> None:
        self.prepare_container_sbom()
        self.document["packages"][-1]["externalRefs"][0]["referenceLocator"] = "pkg:oci/cloudattack@sha256%3A" + "0" * 64 + "?arch=amd64&tag=qualified-amd64"
        self.write_raw()
        with self.assertRaisesRegex(ValueError, "PURL does not match"):
            self.enrich_container()

    def test_accepts_syft_root_checksum_as_distinct_from_oci_image_digests(self) -> None:
        self.prepare_container_sbom()
        evidence = self.enrich_container()
        identity = evidence["container_identity"]
        self.assertNotIn(identity["syft_root_package_checksum"], json.loads(self.image_identity.read_text())[
            "runtime_image_digests"
        ])

    def test_rejects_sbom_bound_to_a_different_image_reference(self) -> None:
        self.prepare_container_sbom()
        identity = json.loads(self.image_identity.read_text())
        identity["image_reference"] = "cloudattack:qualified-arm64"
        self.image_identity.write_text(json.dumps(identity), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "does not match the SBOM image reference and architecture"):
            self.enrich_container()

    def test_rejects_missing_container_identity_relationship(self) -> None:
        self.prepare_container_sbom()
        self.document["relationships"] = [item for item in self.document["relationships"] if item["relationshipType"] != "DESCRIBES"]
        self.write_raw()
        with self.assertRaisesRegex(ValueError, "does not describe"):
            self.enrich_container()

    def test_rejects_duplicate_container_package(self) -> None:
        self.prepare_container_sbom()
        self.document["packages"].append(dict(self.document["packages"][-1]))
        self.write_raw()
        with self.assertRaisesRegex(ValueError, "unexpected or duplicate package"):
            self.enrich_container()

    def test_rejects_unknown_container_package_version(self) -> None:
        self.prepare_container_sbom()
        self.document["packages"][-1]["versionInfo"] = "UNKNOWN"
        self.write_raw()
        with self.assertRaisesRegex(ValueError, "exact qualified image tag"):
            self.enrich_container()

    def test_rejects_tampered_source_revision_label(self) -> None:
        self.prepare_container_sbom(revision="b" * 40)
        with self.assertRaisesRegex(ValueError, "labels do not match"):
            self.enrich_container()

    def test_rejects_incorrect_executable_checksum(self) -> None:
        self.prepare_container_sbom()
        self.document["files"][0]["checksums"][0]["checksumValue"] = "0" * 64
        self.write_raw()
        with self.assertRaisesRegex(ValueError, "executable file checksum"):
            self.enrich_container()

    def test_rejects_incorrect_container_licence_metadata(self) -> None:
        self.prepare_container_sbom()
        self.document["packages"][-1]["licenseDeclared"] = CLOUDATTACK_LICENSE
        self.write_raw()
        with self.assertRaisesRegex(ValueError, "aggregate licence metadata"):
            self.enrich_container()

    def test_failed_container_enrichment_retention_is_configured(self) -> None:
        workflow = (Path(__file__).parents[1] / ".github/workflows/container.yml").read_text(encoding="utf-8")
        diagnostic_step = workflow.split("- name: Retain raw SBOM and image archive after qualification failure", 1)[1].split("- name:", 1)[0]
        self.assertIn("if: ${{ failure() }}", diagnostic_step)
        self.assertIn("image-sbom-${{ matrix.arch }}.raw.spdx.json", diagnostic_step)
        self.assertIn("cloudattack-image-${{ matrix.arch }}.tar", diagnostic_step)
        self.assertIn("container-image-before-${{ matrix.arch }}.json", diagnostic_step)
        self.assertIn("container-image-after-${{ matrix.arch }}.json", diagnostic_step)
        self.assertIn("container-runtime-identities-${{ matrix.arch }}.json", diagnostic_step)
        self.assertIn("container-build-identity.json", diagnostic_step)
        self.assertIn("container-diagnostic-${{ matrix.arch }}.txt", diagnostic_step)
        self.assertIn("retention-days: 7", diagnostic_step)
        self.assertIn("Upload diagnostic preflight evidence", workflow)
        self.assertIn("diagnostic-container-${{ matrix.arch }}", workflow)
        self.assertIn("--image-digest \"$config_digest\"", workflow)
        self.assertNotIn("--image-config-digest", workflow)


if __name__ == "__main__":
    unittest.main()
