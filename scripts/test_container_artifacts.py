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
from container_image_identity import inspect_docker_archive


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
            config["rootfs"] = {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(layer_bytes).hexdigest()]}
            config_bytes = json.dumps(config, separators=(",", ":"), sort_keys=True).encode()
            image_id = "sha256:" + hashlib.sha256(config_bytes).hexdigest()
            config_path = f"blobs/sha256/{image_id.removeprefix('sha256:')}"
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
                {"name": "cloudattack", "SPDXID": container_id, "versionInfo": f"qualified-{architecture}", "primaryPackagePurpose": "CONTAINER", "licenseDeclared": "NOASSERTION", "licenseConcluded": "NOASSERTION", "checksums": [{"algorithm": "SHA256", "checksumValue": image_id.removeprefix("sha256:")}], "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceLocator": f"pkg:oci/cloudattack@sha256%3A{image_id.removeprefix('sha256:')}?arch={architecture}&tag=qualified-{architecture}", "referenceType": "purl"}]},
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
            descriptor_digest = "sha256:" + hashlib.sha256(b"synthetic manifest" + config_bytes).hexdigest()
            archive_evidence = inspect_docker_archive(archive, image_reference, image_id, "1.1.0-rc.1", REVISION, architecture)
            runtime_identities = [
                {"case": case, "exit_code": status, "container_image_id": image_id}
                for case, status in {"version": 0, "safe-all": 0, "report-only": 0, "new-or-changed": 1, "all-block": 1, "incomplete-block": 1, "invalid-input": 2}.items()
            ]
            runtime_name = f"container-runtime-identities-{architecture}.json"
            runtime_path = self.directory / runtime_name
            runtime_path.write_text(json.dumps(runtime_identities), encoding="utf-8")
            runtime_digest = hashlib.sha256(runtime_path.read_bytes()).hexdigest()
            identity = {
                "schema_version": 1,
                "image_reference": image_reference,
                "platform": f"linux/{architecture}",
                "config_digest": image_id,
                "output_descriptor": {"digest": descriptor_digest, "media_type": "application/vnd.oci.image.manifest.v1+json", "size": 500},
                "docker_image_id": image_id,
                "docker_image_id_kind": "config",
                "legacy_config_id_comparison": {
                    "comparison": "docker-inspect-id versus archive config digest",
                    "docker_inspect_id": image_id,
                    "archive_config_digest": image_id,
                    "equal": True,
                    "interpretation": "equal identifiers",
                },
                "docker_descriptor": None,
                "docker_inspect_before": {
                    "id": image_id, "image_reference": image_reference, "repo_tags": [image_reference], "repo_digests": [],
                    "os": "linux", "architecture": architecture, "rootfs_diff_ids": config["rootfs"]["diff_ids"],
                    "labels": config["config"]["Labels"], "user": "65532:65532", "entrypoint": ["/cloudattack"],
                },
                "docker_inspect_after": {
                    "id": image_id, "image_reference": image_reference, "repo_tags": [image_reference], "repo_digests": [],
                    "os": "linux", "architecture": architecture, "rootfs_diff_ids": config["rootfs"]["diff_ids"],
                    "labels": config["config"]["Labels"], "user": "65532:65532", "entrypoint": ["/cloudattack"],
                },
                "phase_inspections": {},
                "phase_environments": {},
                "selected_platform_manifest": None,
                "repo_digests": [],
                "repo_tags": [image_reference],
                "rootfs_diff_ids": config["rootfs"]["diff_ids"],
                "os": "linux",
                "architecture": architecture,
                "archive": archive_evidence,
                "runtime_image_digests": sorted({image_id, descriptor_digest}),
                "runner_environment": {
                    "runner": {"os": "Linux", "architecture": "x86_64" if architecture == "amd64" else "aarch64", "github_image_os": "ubuntu24", "github_image_version": "20261201.1", "github_runner_arch": "X64" if architecture == "amd64" else "ARM64"},
                    "docker": {"client_version": "29.1.1", "client_api": "1.52", "server_version": "29.1.1", "server_api": "1.52", "storage_driver": "overlayfs", "image_store_driver_type": None},
                    "buildx": {"version": "github.com/docker/buildx v0.31.0", "driver": "docker-container", "buildkit_version": "v0.25.0"},
                },
                "runtime_container_identities": runtime_identities,
                "runtime_identities_sha256": runtime_digest,
            }
            identity["phase_inspections"] = {
                "before": identity["docker_inspect_before"],
                "pre-scan": identity["docker_inspect_before"],
                "post-scan": identity["docker_inspect_after"],
                "after": identity["docker_inspect_after"],
            }
            identity["phase_environments"] = {
                phase: identity["runner_environment"]
                for phase in ("before", "pre-scan", "post-scan", "after")
            }
            identity_name = f"container-identity-{architecture}.json"
            identity_path = self.directory / identity_name
            identity_path.write_text(json.dumps(identity), encoding="utf-8")
            identity_digest = hashlib.sha256(identity_path.read_bytes()).hexdigest()
            reviewed_packages = json.loads(json.dumps(packages))
            reviewed_packages[0]["licenseDeclared"] = CLOUDATTACK_LICENSE
            reviewed_packages[0]["licenseConcluded"] = CLOUDATTACK_LICENSE
            reviewed_packages[1]["licenseDeclared"] = YAML_LICENSE
            reviewed_packages[1]["licenseConcluded"] = YAML_LICENSE
            reviewed_packages[2]["licenseConcluded"] = GO_LICENSE
            sbom_doc = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "cloudattack", "creationInfo": {"creators": ["Organization: Anchore, Inc", "Tool: syft-1.57.2"]}, "packages": reviewed_packages, "relationships": relationships, "files": raw_doc["files"], "hasExtractedLicensingInfos": [{"licenseId": CLOUDATTACK_LICENSE, "extractedText": Path("LICENSE").read_text(encoding="utf-8")}], "annotations": [{"comment": f"{REVISION} {image_id} (type config) {descriptor_digest} {archive_digest} {raw_digest}"}]}
            sbom.write_text(json.dumps(sbom_doc), encoding="utf-8")
            record = {
                "schema_version": 1,
                "release_tag": TAG,
                "source_revision": REVISION,
                "platform": f"linux/{architecture}",
                "image_reference": image_reference,
                "docker_image_id": image_id,
                "docker_image_id_kind": "config",
                "image_archive": archive_name,
                "image_archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
                "sbom_file": sbom_name,
                "sbom_sha256": hashlib.sha256(sbom.read_bytes()).hexdigest(),
                "raw_sbom_file": raw_sbom_name,
                "raw_sbom_sha256": raw_digest,
                "image_identity_file": identity_name,
                "image_identity_sha256": identity_digest,
                "runtime_identities_file": runtime_name,
                "runtime_identities_sha256": runtime_digest,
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

    def test_rejects_runtime_image_id_not_linked_to_verified_image(self) -> None:
        runtime_path = self.directory / "container-runtime-identities-amd64.json"
        runtime_ids = json.loads(runtime_path.read_text(encoding="utf-8"))
        runtime_ids[0]["container_image_id"] = "sha256:" + "f" * 64
        runtime_path.write_text(json.dumps(runtime_ids), encoding="utf-8")
        runtime_digest = hashlib.sha256(runtime_path.read_bytes()).hexdigest()

        identity_path = self.directory / "container-identity-amd64.json"
        identity = json.loads(identity_path.read_text(encoding="utf-8"))
        identity["runtime_container_identities"] = runtime_ids
        identity["runtime_identities_sha256"] = runtime_digest
        identity_path.write_text(json.dumps(identity), encoding="utf-8")
        identity_digest = hashlib.sha256(identity_path.read_bytes()).hexdigest()

        record_path = self.directory / "container-image-amd64.json"
        record = json.loads(record_path.read_text(encoding="utf-8"))
        record["runtime_identities_sha256"] = runtime_digest
        record["image_identity_sha256"] = identity_digest
        record_path.write_text(json.dumps(record), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "runtime version image ID or exit status"):
            MODULE.verify(self.directory, TAG, REVISION)

    def test_rejects_enriched_sbom_that_rewrites_scanner_container_identity(self) -> None:
        sbom_path = self.directory / "image-sbom-amd64.spdx.json"
        document = json.loads(sbom_path.read_text(encoding="utf-8"))
        package = next(item for item in document["packages"] if item["name"] == "cloudattack")
        altered = "d" * 64
        package["checksums"][0]["checksumValue"] = altered
        package["externalRefs"][0]["referenceLocator"] = f"pkg:oci/cloudattack@sha256%3A{altered}?arch=amd64&tag=qualified-amd64"
        sbom_path.write_text(json.dumps(document), encoding="utf-8")
        record_path = self.directory / "container-image-amd64.json"
        record = json.loads(record_path.read_text(encoding="utf-8"))
        record["sbom_sha256"] = hashlib.sha256(sbom_path.read_bytes()).hexdigest()
        record_path.write_text(json.dumps(record), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "changed scanner container identity"):
            MODULE.verify(self.directory, TAG, REVISION)

    def test_rejects_enriched_sbom_missing_typed_descriptor_correlation(self) -> None:
        sbom_path = self.directory / "image-sbom-amd64.spdx.json"
        document = json.loads(sbom_path.read_text(encoding="utf-8"))
        document["annotations"][0]["comment"] = f"{REVISION} sha256:{'a' * 64} (type config) image archive raw SBOM"
        sbom_path.write_text(json.dumps(document), encoding="utf-8")
        record_path = self.directory / "container-image-amd64.json"
        record = json.loads(record_path.read_text(encoding="utf-8"))
        record["sbom_sha256"] = hashlib.sha256(sbom_path.read_bytes()).hexdigest()
        record_path.write_text(json.dumps(record), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "not correlated to source, image, image archive, and raw SBOM"):
            MODULE.verify(self.directory, TAG, REVISION)


if __name__ == "__main__":
    unittest.main()
