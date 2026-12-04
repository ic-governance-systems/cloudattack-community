"""Adversarial coverage for Docker/OCI container image identity relationships."""
import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from container_image_identity import (
    archive_identity_matches,
    build_metadata_diagnostic,
    inspect_docker_archive,
    inspect_oci_archive,
    sanitize_build_metadata,
    validate_config,
    validate_image_identity,
    verify_loaded_image,
)
from enrich_runtime_sbom import CLOUDATTACK_LICENSE


VERSION = "1.1.0-rc.5"
REVISION = "a" * 40
IMAGE_REF = "cloudattack:qualified-amd64"
ARCH = "amd64"


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def make_layer(executable: bytes = b"verified cloudattack executable") -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as layer:
        member = tarfile.TarInfo("cloudattack")
        member.size = len(executable)
        member.mode = 0o555
        layer.addfile(member, io.BytesIO(executable))
    return buffer.getvalue()


def make_config(architecture: str, layer: bytes, *, revision: str = REVISION, version: str = VERSION) -> bytes:
    config = {
        "architecture": architecture,
        "os": "linux",
        "rootfs": {"type": "layers", "diff_ids": [sha(layer)]},
        "config": {
            "Labels": {
                "org.opencontainers.image.version": version,
                "org.opencontainers.image.revision": revision,
                "org.opencontainers.image.licenses": CLOUDATTACK_LICENSE,
            },
            "Entrypoint": ["/cloudattack"],
            "User": "65532:65532",
        },
    }
    return json.dumps(config, sort_keys=True, separators=(",", ":")).encode()


def add_tar_file(tar: tarfile.TarFile, name: str, data: bytes) -> None:
    member = tarfile.TarInfo(name)
    member.size = len(data)
    tar.addfile(member, io.BytesIO(data))


class ContainerImageIdentityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="cloudattack-image-id-")
        self.directory = Path(self.temp.name)
        self.layer = make_layer()
        self.config = make_config(ARCH, self.layer)
        self.config_digest = sha(self.config)
        self.descriptor_digest = sha(b"canonical single-platform manifest")
        self.image_ref = IMAGE_REF
        self.archive = self.directory / "image.tar"
        self.manifest_bytes = json.dumps([{
            "Config": f"blobs/sha256/{self.config_digest.removeprefix('sha256:')}",
            "RepoTags": [self.image_ref],
            "Layers": ["layer.tar"],
        }], separators=(",", ":")).encode()
        with tarfile.open(self.archive, "w:") as image:
            add_tar_file(image, "manifest.json", self.manifest_bytes)
            add_tar_file(image, f"blobs/sha256/{self.config_digest.removeprefix('sha256:')}", self.config)
            add_tar_file(image, "layer.tar", self.layer)
        self.archive_identity = inspect_docker_archive(
            self.archive, self.image_ref, self.config_digest, VERSION, REVISION, ARCH
        )
        self.metadata = {
            "containerimage.config.digest": self.config_digest,
            "containerimage.digest": self.descriptor_digest,
            "containerimage.descriptor": {
                "digest": self.descriptor_digest,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "size": 500,
                "annotations": {"config.digest": self.config_digest},
            },
        }
        self.snapshot_config = {
            "id": self.config_digest,
            "image_reference": self.image_ref,
            "repo_tags": [self.image_ref],
            "repo_digests": [],
            "os": "linux",
            "architecture": ARCH,
            "config_digest": self.config_digest,
            "descriptor": None,
            "manifests": [],
            "rootfs_diff_ids": [sha(self.layer)],
            "labels": {
                "org.opencontainers.image.version": VERSION,
                "org.opencontainers.image.revision": REVISION,
                "org.opencontainers.image.licenses": CLOUDATTACK_LICENSE,
            },
            "user": "65532:65532",
            "entrypoint": ["/cloudattack"],
        }
        self.snapshot_descriptor = json.loads(json.dumps(self.snapshot_config))
        self.snapshot_descriptor.update({
            "id": self.descriptor_digest,
            "descriptor": {
                "digest": self.descriptor_digest,
                "media_type": "application/vnd.oci.image.manifest.v1+json",
                "size": 500,
            },
        })

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_accepts_classic_docker_config_id(self) -> None:
        result = validate_image_identity(
            self.metadata, self.snapshot_config.copy(), self.snapshot_config.copy(), self.archive_identity,
            image_reference=self.image_ref, architecture=ARCH,
        )
        self.assertEqual(result["docker_image_id_kind"], "config")
        self.assertEqual(result["config_digest"], self.config_digest)

    def test_derives_config_digest_from_verified_docker_archive_when_buildx_omits_it(self) -> None:
        archive = inspect_docker_archive(self.archive, self.image_ref, None, VERSION, REVISION, ARCH)
        self.assertEqual(archive["config_digest"], self.config_digest)

    def test_accepts_containerd_manifest_id_without_equating_it_to_config(self) -> None:
        result = validate_image_identity(
            self.metadata, self.snapshot_descriptor.copy(), self.snapshot_descriptor.copy(), self.archive_identity,
            image_reference=self.image_ref, architecture=ARCH,
        )
        self.assertEqual(result["docker_image_id_kind"], "manifest")
        self.assertNotEqual(result["docker_image_id"], result["config_digest"])
        self.assertFalse(result["legacy_config_id_comparison"]["equal"])

    def test_accepts_missing_buildx_config_digest_only_with_docker_descriptor_evidence(self) -> None:
        metadata = json.loads(json.dumps(self.metadata))
        metadata["containerimage.config.digest"] = None
        result = validate_image_identity(
            metadata, self.snapshot_descriptor.copy(), self.snapshot_descriptor.copy(), self.archive_identity,
            image_reference=self.image_ref, architecture=ARCH,
        )
        self.assertEqual(result["config_digest"], self.config_digest)
        self.assertEqual(result["docker_image_id_kind"], "manifest")

        config_id_with_descriptor = json.loads(json.dumps(self.snapshot_config))
        config_id_with_descriptor["descriptor"] = self.snapshot_descriptor["descriptor"]
        result = validate_image_identity(
            metadata, config_id_with_descriptor, json.loads(json.dumps(config_id_with_descriptor)), self.archive_identity,
            image_reference=self.image_ref, architecture=ARCH,
        )
        self.assertEqual(result["config_digest"], self.config_digest)
        self.assertEqual(result["docker_image_id_kind"], "config")

        with self.assertRaisesRegex(ValueError, "no output descriptor relationship"):
            validate_image_identity(
                metadata, self.snapshot_config.copy(), self.snapshot_config.copy(), self.archive_identity,
                image_reference=self.image_ref, architecture=ARCH,
            )

    def test_accepts_index_id_only_with_the_requested_platform_manifest_relation(self) -> None:
        index_digest = "sha256:" + "b" * 64
        platform_digest = "sha256:" + "c" * 64
        metadata = json.loads(json.dumps(self.metadata))
        metadata["containerimage.digest"] = index_digest
        metadata["containerimage.descriptor"].update({
            "digest": index_digest,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "size": 900,
        })
        before = json.loads(json.dumps(self.snapshot_config))
        before.update({
            "id": index_digest,
            "descriptor": {"digest": index_digest, "media_type": "application/vnd.oci.image.index.v1+json", "size": 900},
            "manifests": [{"digest": platform_digest, "media_type": "application/vnd.oci.image.manifest.v1+json", "platform": "linux/amd64"}],
        })
        result = validate_image_identity(metadata, before, json.loads(json.dumps(before)), self.archive_identity, image_reference=self.image_ref, architecture=ARCH)
        self.assertEqual(result["docker_image_id_kind"], "index")
        self.assertEqual(result["selected_platform_manifest"]["digest"], platform_digest)

        before["manifests"] = [{"digest": platform_digest, "platform": "linux/arm64"}]
        with self.assertRaisesRegex(ValueError, "requested platform manifest"):
            validate_image_identity(metadata, before, json.loads(json.dumps(before)), self.archive_identity, image_reference=self.image_ref, architecture=ARCH)

    def test_rejects_unknown_docker_image_id(self) -> None:
        bad = json.loads(json.dumps(self.snapshot_config))
        bad["id"] = "sha256:" + "f" * 64
        with self.assertRaisesRegex(ValueError, "no typed relationship"):
            validate_image_identity(self.metadata, bad, bad.copy(), self.archive_identity, image_reference=self.image_ref, architecture=ARCH)

    def test_sanitizes_buildkit_metadata_to_allowlisted_identity_fields(self) -> None:
        raw = dict(self.metadata)
        raw["buildx.build.provenance"] = {"secret-looking-context": "must-not-be-retained"}
        raw["containerimage.descriptor"] = dict(raw["containerimage.descriptor"], annotations={
            "config.digest": self.config_digest,
            "unreviewed": "must-not-be-retained",
        })
        source = self.directory / "buildx-raw.json"
        output = self.directory / "buildx-safe.json"
        source.write_text(json.dumps(raw), encoding="utf-8")
        safe = sanitize_build_metadata(source, output)
        self.assertEqual(set(safe), {"containerimage.config.digest", "containerimage.digest", "containerimage.descriptor"})
        self.assertEqual(safe["containerimage.descriptor"]["annotations"], {"config.digest": self.config_digest})
        self.assertNotIn("secret-looking-context", output.read_text(encoding="utf-8"))

    def test_sanitizes_missing_config_digest_without_inventing_a_value(self) -> None:
        raw = dict(self.metadata)
        raw.pop("containerimage.config.digest")
        source = self.directory / "buildx-config-absent.json"
        output = self.directory / "buildx-config-absent-safe.json"
        source.write_text(json.dumps(raw), encoding="utf-8")
        safe = sanitize_build_metadata(source, output)
        self.assertIsNone(safe["containerimage.config.digest"])
        self.assertIsNone(json.loads(output.read_text(encoding="utf-8"))["containerimage.config.digest"])

    def test_build_metadata_failure_diagnostic_is_allowlisted(self) -> None:
        source = self.directory / "buildx-malformed.json"
        source.write_text(json.dumps({
            "containerimage.config.digest": None,
            "containerimage.digest": "sha256:" + "d" * 64,
            "containerimage.descriptor": {"digest": "sha256:" + "e" * 64, "mediaType": "application/vnd.oci.image.manifest.v1+json", "size": 512},
            "buildx.build.provenance": {"credential": "must-not-be-retained"},
        }), encoding="utf-8")
        diagnostic = build_metadata_diagnostic(source)
        encoded = json.dumps(diagnostic)
        self.assertFalse(diagnostic["fields"]["containerimage.config.digest"]["sha256_valid"])
        self.assertTrue(diagnostic["fields"]["containerimage.digest"]["sha256_valid"])
        self.assertNotIn("buildx.build.provenance", encoded)
        self.assertNotIn("must-not-be-retained", encoded)

    def test_rejects_conflicting_buildx_config_annotation(self) -> None:
        metadata = json.loads(json.dumps(self.metadata))
        metadata["containerimage.descriptor"]["annotations"]["config.digest"] = "sha256:" + "f" * 64
        with self.assertRaisesRegex(ValueError, "config annotation"):
            validate_image_identity(metadata, self.snapshot_config.copy(), self.snapshot_config.copy(), self.archive_identity, image_reference=self.image_ref, architecture=ARCH)

    def test_rejects_ambiguous_equal_config_and_descriptor_digest(self) -> None:
        metadata = json.loads(json.dumps(self.metadata))
        metadata["containerimage.digest"] = self.config_digest
        metadata["containerimage.descriptor"].update({"digest": self.config_digest})
        before = json.loads(json.dumps(self.snapshot_config))
        with self.assertRaisesRegex(ValueError, "identity is ambiguous"):
            validate_image_identity(metadata, before, json.loads(json.dumps(before)), self.archive_identity, image_reference=self.image_ref, architecture=ARCH)

    def test_rejects_changed_tag_target_between_capture_points(self) -> None:
        after = json.loads(json.dumps(self.snapshot_descriptor))
        with self.assertRaisesRegex(ValueError, "identity changed"):
            validate_image_identity(self.metadata, self.snapshot_config.copy(), after, self.archive_identity, image_reference=self.image_ref, architecture=ARCH)

    def test_rejects_wrong_platform_and_missing_reference(self) -> None:
        wrong = json.loads(json.dumps(self.snapshot_config))
        wrong["architecture"] = "arm64"
        with self.assertRaisesRegex(ValueError, "platform"):
            validate_image_identity(self.metadata, wrong, wrong.copy(), self.archive_identity, image_reference=self.image_ref, architecture=ARCH)
        missing = json.loads(json.dumps(self.snapshot_config))
        missing["repo_tags"] = []
        with self.assertRaisesRegex(ValueError, "reference"):
            validate_image_identity(self.metadata, missing, missing.copy(), self.archive_identity, image_reference=self.image_ref, architecture=ARCH)

    def test_rejects_tampered_config_and_layer(self) -> None:
        with tarfile.open(self.archive, "r:") as source:
            contents = {item.name: source.extractfile(item).read() for item in source.getmembers() if item.isfile()}
        contents["layer.tar"] += b"tamper"
        tampered = self.directory / "tampered.tar"
        with tarfile.open(tampered, "w:") as output:
            for name, data in contents.items():
                add_tar_file(output, name, data)
        with self.assertRaisesRegex(ValueError, "DiffIDs"):
            inspect_docker_archive(tampered, self.image_ref, self.config_digest, VERSION, REVISION, ARCH)

    def test_rejects_unexpected_image_labels_without_retaining_their_values(self) -> None:
        config = json.loads(self.config)
        config["config"]["Labels"]["unexpected.private.label"] = "must-not-be-retained"
        raw = json.dumps(config, sort_keys=True, separators=(",", ":")).encode()
        with self.assertRaisesRegex(ValueError, "unexpected or missing identity labels"):
            validate_config(raw, sha(raw), VERSION, REVISION, ARCH)

    def test_accepts_valid_oci_layout_and_verifies_manifest_and_index_identity(self) -> None:
        config_digest = self.config_digest
        manifest = {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config_digest, "size": len(self.config)},
            "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": sha(self.layer), "size": len(self.layer)}],
        }
        manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
        manifest_digest = sha(manifest_bytes)
        index = {
            "schemaVersion": 2,
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": manifest_digest,
                "size": len(manifest_bytes),
                "platform": {"os": "linux", "architecture": ARCH},
            }],
        }
        index_bytes = json.dumps(index, sort_keys=True, separators=(",", ":")).encode()
        index_digest = sha(index_bytes)
        oci = self.directory / "image.oci.tar"
        with tarfile.open(oci, "w:") as archive:
            add_tar_file(archive, "oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
            add_tar_file(archive, "index.json", index_bytes)
            add_tar_file(archive, f"blobs/sha256/{manifest_digest.removeprefix('sha256:')}", manifest_bytes)
            add_tar_file(archive, f"blobs/sha256/{config_digest.removeprefix('sha256:')}", self.config)
            layer_digest = sha(self.layer)
            add_tar_file(archive, f"blobs/sha256/{layer_digest.removeprefix('sha256:')}", self.layer)
        result = inspect_oci_archive(oci, config_digest, VERSION, REVISION, ARCH, IMAGE_REF)
        self.assertEqual(result["platform_manifest_digest"], manifest_digest)
        self.assertEqual(result["platform_manifest_size"], len(manifest_bytes))
        self.assertEqual(result["config_digest"], config_digest)
        self.assertEqual(result["executable_sha256"], hashlib.sha256(b"verified cloudattack executable").hexdigest())

        # Docker 28 emits an OCI root index with a single descriptor that omits
        # its platform extension, plus a Docker compatibility manifest. The
        # platform must come from the referenced config, and the saved tag and
        # layer paths must agree with that descriptor graph.
        untyped_index = json.loads(json.dumps(index))
        untyped_index["manifests"][0].pop("platform")
        untyped_index_bytes = json.dumps(untyped_index, sort_keys=True, separators=(",", ":")).encode()
        compat_manifest = [{
            "Config": f"blobs/sha256/{config_digest.removeprefix('sha256:')}",
            "RepoTags": [IMAGE_REF],
            "Layers": [f"blobs/sha256/{sha(self.layer).removeprefix('sha256:')}"],
        }]
        compatible_oci = self.directory / "docker-save-oci.tar"
        with tarfile.open(compatible_oci, "w:") as archive:
            add_tar_file(archive, "oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
            add_tar_file(archive, "index.json", untyped_index_bytes)
            add_tar_file(archive, "manifest.json", json.dumps(compat_manifest, separators=(",", ":")).encode())
            add_tar_file(archive, f"blobs/sha256/{manifest_digest.removeprefix('sha256:')}", manifest_bytes)
            add_tar_file(archive, f"blobs/sha256/{config_digest.removeprefix('sha256:')}", self.config)
            add_tar_file(archive, f"blobs/sha256/{sha(self.layer).removeprefix('sha256:')}", self.layer)
        compatible = inspect_oci_archive(compatible_oci, config_digest, VERSION, REVISION, ARCH, IMAGE_REF)
        self.assertEqual(compatible["platform_manifest_digest"], manifest_digest)
        self.assertTrue(compatible["docker_compat_manifest_sha256"])
        self.assertEqual(
            inspect_oci_archive(compatible_oci, None, VERSION, REVISION, ARCH, IMAGE_REF)["config_digest"],
            config_digest,
        )
        missing_buildx_config = {
            "containerimage.config.digest": None,
            "containerimage.digest": manifest_digest,
            "containerimage.descriptor": {
                "digest": manifest_digest,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "size": len(manifest_bytes),
            },
        }
        manifest_snapshot = json.loads(json.dumps(self.snapshot_descriptor))
        manifest_snapshot.update({
            "id": manifest_digest,
            "descriptor": {"digest": manifest_digest, "media_type": "application/vnd.oci.image.manifest.v1+json", "size": len(manifest_bytes)},
        })
        reserialized = validate_image_identity(
            missing_buildx_config,
            json.loads(json.dumps(manifest_snapshot)),
            json.loads(json.dumps(manifest_snapshot)),
            compatible,
            image_reference=IMAGE_REF,
            architecture=ARCH,
        )
        self.assertEqual(reserialized["config_digest"], config_digest)
        wrong_descriptor = json.loads(json.dumps(missing_buildx_config))
        wrong_digest = "sha256:" + "d" * 64
        wrong_descriptor["containerimage.digest"] = wrong_digest
        wrong_descriptor["containerimage.descriptor"]["digest"] = wrong_digest
        wrong_snapshot = json.loads(json.dumps(manifest_snapshot))
        wrong_snapshot["id"] = wrong_digest
        wrong_snapshot["descriptor"]["digest"] = wrong_digest
        with self.assertRaisesRegex(ValueError, "OCI archive manifest does not match"):
            validate_image_identity(
                wrong_descriptor,
                wrong_snapshot,
                json.loads(json.dumps(wrong_snapshot)),
                compatible,
                image_reference=IMAGE_REF,
                architecture=ARCH,
            )
        ambiguous_index = {
            "schemaVersion": 2,
            "manifests": [
                untyped_index["manifests"][0],
                {**index["manifests"][0], "annotations": {"org.opencontainers.image.ref.name": "other"}},
            ],
        }
        ambiguous_archive = self.directory / "ambiguous-index.oci.tar"
        with tarfile.open(ambiguous_archive, "w:") as archive:
            add_tar_file(archive, "oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
            add_tar_file(archive, "index.json", json.dumps(ambiguous_index, separators=(",", ":")).encode())
            add_tar_file(archive, f"blobs/sha256/{manifest_digest.removeprefix('sha256:')}", manifest_bytes)
            add_tar_file(archive, f"blobs/sha256/{config_digest.removeprefix('sha256:')}", self.config)
            add_tar_file(archive, f"blobs/sha256/{sha(self.layer).removeprefix('sha256:')}", self.layer)
        with self.assertRaisesRegex(ValueError, "ambiguous descriptors"):
            inspect_oci_archive(ambiguous_archive, config_digest, VERSION, REVISION, ARCH, IMAGE_REF)

        wrong_tag_archive = self.directory / "wrong-tag-oci.tar"
        bad_tag_manifest = [{**compat_manifest[0], "RepoTags": ["cloudattack:other"]}]
        with tarfile.open(wrong_tag_archive, "w:") as archive:
            add_tar_file(archive, "oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
            add_tar_file(archive, "index.json", untyped_index_bytes)
            add_tar_file(archive, "manifest.json", json.dumps(bad_tag_manifest, separators=(",", ":")).encode())
            add_tar_file(archive, f"blobs/sha256/{manifest_digest.removeprefix('sha256:')}", manifest_bytes)
            add_tar_file(archive, f"blobs/sha256/{config_digest.removeprefix('sha256:')}", self.config)
            add_tar_file(archive, f"blobs/sha256/{sha(self.layer).removeprefix('sha256:')}", self.layer)
        with self.assertRaisesRegex(ValueError, "compatibility manifest tag"):
            inspect_oci_archive(wrong_tag_archive, config_digest, VERSION, REVISION, ARCH, IMAGE_REF)

        manifest_metadata = {
            "containerimage.config.digest": config_digest,
            "containerimage.digest": manifest_digest,
            "containerimage.descriptor": {
                "digest": manifest_digest,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "size": len(manifest_bytes),
            },
        }
        manifest_snapshot = json.loads(json.dumps(self.snapshot_descriptor))
        manifest_snapshot.update({
            "id": manifest_digest,
            "descriptor": {"digest": manifest_digest, "media_type": "application/vnd.oci.image.manifest.v1+json", "size": len(manifest_bytes)},
        })
        validated = validate_image_identity(
            manifest_metadata, json.loads(json.dumps(manifest_snapshot)), json.loads(json.dumps(manifest_snapshot)), result,
            image_reference=self.image_ref, architecture=ARCH,
        )
        self.assertEqual(validated["docker_image_id_kind"], "manifest")

        index_metadata = json.loads(json.dumps(manifest_metadata))
        index_metadata["containerimage.digest"] = index_digest
        index_metadata["containerimage.descriptor"] = {
            "digest": index_digest,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "size": len(index_bytes),
        }
        index_snapshot = json.loads(json.dumps(self.snapshot_config))
        index_snapshot.update({
            "id": index_digest,
            "descriptor": {"digest": index_digest, "media_type": "application/vnd.oci.image.index.v1+json", "size": len(index_bytes)},
            "manifests": [{
                "digest": manifest_digest,
                "media_type": "application/vnd.oci.image.manifest.v1+json",
                "size": len(manifest_bytes),
                "platform": "linux/amd64",
            }],
        })
        validated = validate_image_identity(
            index_metadata, json.loads(json.dumps(index_snapshot)), json.loads(json.dumps(index_snapshot)), result,
            image_reference=self.image_ref, architecture=ARCH,
        )
        self.assertEqual(validated["docker_image_id_kind"], "index")
        self.assertEqual(validated["selected_platform_manifest"]["digest"], manifest_digest)

        wrong_archive_manifest = dict(result, platform_manifest_digest=sha(b"unexpected platform manifest"))
        with self.assertRaisesRegex(ValueError, "platform manifest digest"):
            validate_image_identity(
                index_metadata, json.loads(json.dumps(index_snapshot)), json.loads(json.dumps(index_snapshot)), wrong_archive_manifest,
                image_reference=self.image_ref, architecture=ARCH,
            )

        bad_index_archive = dict(result, index_sha256=manifest_digest)
        with self.assertRaisesRegex(ValueError, "index digest"):
            validate_image_identity(
                index_metadata, json.loads(json.dumps(index_snapshot)), json.loads(json.dumps(index_snapshot)), bad_index_archive,
                image_reference=self.image_ref, architecture=ARCH,
            )
        bad_index_size = dict(result, index_size=len(index_bytes) + 1)
        with self.assertRaisesRegex(ValueError, "index size"):
            validate_image_identity(
                index_metadata, json.loads(json.dumps(index_snapshot)), json.loads(json.dumps(index_snapshot)), bad_index_size,
                image_reference=self.image_ref, architecture=ARCH,
            )

        broken = self.directory / "broken.oci.tar"
        with tarfile.open(broken, "w:") as output:
            add_tar_file(output, "oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
            add_tar_file(output, "index.json", index_bytes)
            add_tar_file(output, f"blobs/sha256/{manifest_digest.removeprefix('sha256:')}", manifest_bytes + b"tampered")
            add_tar_file(output, f"blobs/sha256/{config_digest.removeprefix('sha256:')}", self.config)
            add_tar_file(output, f"blobs/sha256/{layer_digest.removeprefix('sha256:')}", self.layer)
        with self.assertRaisesRegex(ValueError, "descriptor digest and size"):
            inspect_oci_archive(broken, config_digest, VERSION, REVISION, ARCH, IMAGE_REF)


class LoadedImageVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="cloudattack-loaded-image-")
        self.directory = Path(self.temp.name)
        self.architecture = "arm64"
        self.reference = "cloudattack:qualified-arm64"
        self.layer = make_layer()
        self.config = make_config(self.architecture, self.layer)
        self.config_digest = sha(self.config)
        self.revision = REVISION
        self.version = VERSION
        self.archive = self.directory / "cloudattack-image-arm64.tar"
        self.identity_path = self.directory / "container-identity-arm64.json"
        self.record_path = self.directory / "container-image-arm64.json"
        self._write_oci_fixture()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _write_oci_fixture(self, *, duplicate_platform: bool = False) -> None:
        layer_digest = sha(self.layer)
        manifest = {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": self.config_digest,
                "size": len(self.config),
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": layer_digest,
                "size": len(self.layer),
            }],
        }
        manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
        self.manifest_digest = sha(manifest_bytes)
        descriptor = {
            "mediaType": manifest["mediaType"],
            "digest": self.manifest_digest,
            "size": len(manifest_bytes),
            "platform": {"os": "linux", "architecture": self.architecture},
        }
        index = {"schemaVersion": 2, "manifests": [descriptor, *([descriptor] if duplicate_platform else [])]}
        index_bytes = json.dumps(index, sort_keys=True, separators=(",", ":")).encode()
        with tarfile.open(self.archive, "w:") as output:
            add_tar_file(output, "oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
            add_tar_file(output, "index.json", index_bytes)
            add_tar_file(output, f"blobs/sha256/{self.manifest_digest.removeprefix('sha256:')}", manifest_bytes)
            add_tar_file(output, f"blobs/sha256/{self.config_digest.removeprefix('sha256:')}", self.config)
            add_tar_file(output, f"blobs/sha256/{layer_digest.removeprefix('sha256:')}", self.layer)

        archive_identity = inspect_oci_archive(
            self.archive, self.config_digest, self.version, self.revision,
            self.architecture, self.reference,
        )
        labels = {
            "org.opencontainers.image.version": self.version,
            "org.opencontainers.image.revision": self.revision,
            "org.opencontainers.image.licenses": CLOUDATTACK_LICENSE,
        }
        self.snapshot = {
            "id": self.config_digest,
            "image_reference": self.reference,
            "repo_tags": [self.reference],
            "repo_digests": [],
            "os": "linux",
            "architecture": self.architecture,
            "rootfs_diff_ids": archive_identity["layer_diff_ids"],
            "labels": labels,
            "user": "65532:65532",
            "entrypoint": ["/cloudattack"],
            "descriptor": None,
        }
        self.identity = {
            "image_reference": self.reference,
            "platform": f"linux/{self.architecture}",
            "config_digest": self.config_digest,
            "output_descriptor": {
                "digest": sha(b"buildx descriptor"),
                "media_type": "application/vnd.oci.image.manifest.v1+json",
                "size": 900,
            },
            "selected_platform_manifest": None,
            "docker_inspect_after": {"labels": labels},
            "rootfs_diff_ids": archive_identity["layer_diff_ids"],
            "archive": archive_identity,
        }
        self._write_evidence()

    def _write_evidence(self) -> None:
        identity_bytes = json.dumps(self.identity, sort_keys=True, separators=(",", ":")).encode()
        self.identity_path.write_bytes(identity_bytes)
        record = {
            "release_tag": f"v{self.version}",
            "source_revision": self.revision,
            "platform": f"linux/{self.architecture}",
            "image_reference": self.reference,
            "image_archive": self.archive.name,
            "image_archive_sha256": hashlib.sha256(self.archive.read_bytes()).hexdigest(),
            "image_identity_file": self.identity_path.name,
            "image_identity_sha256": hashlib.sha256(identity_bytes).hexdigest(),
        }
        self.record_path.write_text(json.dumps(record), encoding="utf-8")

    def _loaded_snapshot(self, *, image_id: str | None = None, descriptor: dict | None = None) -> dict:
        value = dict(self.snapshot)
        value["id"] = image_id or self.manifest_digest
        value["descriptor"] = descriptor or {
            "digest": self.manifest_digest,
            "media_type": "application/vnd.oci.image.manifest.v1+json",
            "size": self.identity["archive"]["platform_manifest_size"],
        }
        return value

    def test_accepts_verified_archive_platform_manifest_loaded_on_amd64_runner(self) -> None:
        with patch("container_image_identity._docker_snapshot", return_value=self._loaded_snapshot()):
            result = verify_loaded_image(self.directory, "arm64")
        self.assertEqual(result["id"], self.manifest_digest)

    def test_rejects_unknown_digest_or_missing_loaded_descriptor(self) -> None:
        unknown = self._loaded_snapshot(image_id=sha(b"unknown"))
        missing = self._loaded_snapshot()
        missing["descriptor"] = None
        for snapshot in (unknown, missing):
            with self.subTest(snapshot=snapshot["id"]):
                with patch("container_image_identity._docker_snapshot", return_value=snapshot):
                    with self.assertRaises(ValueError):
                        verify_loaded_image(self.directory, "arm64")

    def test_rejects_incorrect_loaded_descriptor_digest_media_type_or_size(self) -> None:
        for key, value in (
            ("digest", sha(b"wrong manifest")),
            ("media_type", "application/vnd.docker.distribution.manifest.v2+json"),
            ("size", self.identity["archive"]["platform_manifest_size"] + 1),
        ):
            snapshot = self._loaded_snapshot()
            snapshot["descriptor"][key] = value
            with self.subTest(field=key):
                with patch("container_image_identity._docker_snapshot", return_value=snapshot):
                    with self.assertRaises(ValueError):
                        verify_loaded_image(self.directory, "arm64")

    def test_rejects_tampered_archive_configuration_or_layers(self) -> None:
        original = self.archive.read_bytes()
        tampered_layer = bytearray(self.layer)
        tampered_layer[-1] ^= 1
        cases = (
            (b'"architecture":"arm64"', b'"architecture":"amd64"'),
            (b"verified cloudattack executable", b"tampered cloudattack executable"),
            (self.layer, bytes(tampered_layer)),
        )
        for marker, replacement in cases:
            self.assertIn(marker, original)
            self.archive.write_bytes(original.replace(marker, replacement, 1))
            record = json.loads(self.record_path.read_text(encoding="utf-8"))
            record["image_archive_sha256"] = hashlib.sha256(self.archive.read_bytes()).hexdigest()
            self.record_path.write_text(json.dumps(record), encoding="utf-8")
            with patch("container_image_identity._docker_snapshot", return_value=self._loaded_snapshot()):
                with self.assertRaises(ValueError):
                    verify_loaded_image(self.directory, "arm64")
            self.archive.write_bytes(original)
            self._write_evidence()

    def test_rejects_wrong_platform_reference_and_changed_runtime_configuration(self) -> None:
        cases = (
            ("os", "windows"),
            ("architecture", "amd64"),
            ("image_reference", "cloudattack:other"),
            ("rootfs_diff_ids", [sha(b"different rootfs")]),
            ("user", "0:0"),
            ("entrypoint", ["/other"]),
            ("labels", {}),
        )
        for key, value in cases:
            snapshot = self._loaded_snapshot()
            snapshot[key] = value
            with self.subTest(field=key):
                with patch("container_image_identity._docker_snapshot", return_value=snapshot):
                    with self.assertRaises(ValueError):
                        verify_loaded_image(self.directory, "arm64")

    def test_rejects_ambiguous_archive_platform_relationship(self) -> None:
        with self.assertRaisesRegex(ValueError, "exactly one descriptor"):
            self._write_oci_fixture(duplicate_platform=True)

    def test_accepts_existing_config_and_buildx_descriptor_identities(self) -> None:
        config_snapshot = dict(self.snapshot)
        with patch("container_image_identity._docker_snapshot", return_value=config_snapshot):
            self.assertEqual(verify_loaded_image(self.directory, "arm64")["id"], self.config_digest)

        descriptor_snapshot = self._loaded_snapshot(
            image_id=self.identity["output_descriptor"]["digest"],
            descriptor=self.identity["output_descriptor"],
        )
        with patch("container_image_identity._docker_snapshot", return_value=descriptor_snapshot):
            self.assertEqual(verify_loaded_image(self.directory, "arm64")["id"], descriptor_snapshot["id"])

    def test_accepts_existing_selected_platform_manifest_identity(self) -> None:
        selected = {
            "digest": self.manifest_digest,
            "media_type": "application/vnd.oci.image.manifest.v1+json",
            "size": self.identity["archive"]["platform_manifest_size"],
            "platform": "linux/arm64",
        }
        self.identity["selected_platform_manifest"] = selected
        self._write_evidence()
        snapshot = self._loaded_snapshot()
        with patch("container_image_identity._docker_snapshot", return_value=snapshot):
            self.assertEqual(verify_loaded_image(self.directory, "arm64")["id"], self.manifest_digest)

    def test_archive_evidence_compatibility_only_allows_legacy_missing_oci_size(self) -> None:
        observed = self.identity["archive"]
        legacy = dict(observed)
        legacy.pop("platform_manifest_size")
        self.assertTrue(archive_identity_matches(legacy, observed))
        wrong_size = dict(legacy, platform_manifest_size=observed["platform_manifest_size"] + 1)
        self.assertFalse(archive_identity_matches(wrong_size, observed))
        wrong_other_field = dict(legacy)
        wrong_other_field.pop("config_digest")
        self.assertFalse(archive_identity_matches(wrong_other_field, observed))


if __name__ == "__main__":
    unittest.main()
