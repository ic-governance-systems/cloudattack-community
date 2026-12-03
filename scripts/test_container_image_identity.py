"""Adversarial coverage for Docker/OCI container image identity relationships."""
import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from container_image_identity import (
    inspect_docker_archive,
    inspect_oci_archive,
    sanitize_build_metadata,
    validate_config,
    validate_image_identity,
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

    def test_accepts_containerd_manifest_id_without_equating_it_to_config(self) -> None:
        result = validate_image_identity(
            self.metadata, self.snapshot_descriptor.copy(), self.snapshot_descriptor.copy(), self.archive_identity,
            image_reference=self.image_ref, architecture=ARCH,
        )
        self.assertEqual(result["docker_image_id_kind"], "manifest")
        self.assertNotEqual(result["docker_image_id"], result["config_digest"])
        self.assertFalse(result["legacy_config_id_comparison"]["equal"])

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
        result = inspect_oci_archive(oci, config_digest, VERSION, REVISION, ARCH)
        self.assertEqual(result["platform_manifest_digest"], manifest_digest)
        self.assertEqual(result["config_digest"], config_digest)
        self.assertEqual(result["executable_sha256"], hashlib.sha256(b"verified cloudattack executable").hexdigest())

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

        bad_index_archive = dict(result, index_sha256=manifest_digest)
        with self.assertRaisesRegex(ValueError, "index digest"):
            validate_image_identity(
                index_metadata, json.loads(json.dumps(index_snapshot)), json.loads(json.dumps(index_snapshot)), bad_index_archive,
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
            inspect_oci_archive(broken, config_digest, VERSION, REVISION, ARCH)


if __name__ == "__main__":
    unittest.main()
