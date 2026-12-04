"""Synthetic, offline tests for publication reconciliation decisions."""
import unittest
import hashlib
import io
import json
import tarfile
import tempfile
from pathlib import Path
from unittest.mock import patch

from publication_recovery import (
    CONTAINER_WORKFLOW,
    RELEASE_WORKFLOW,
    REPOSITORY,
    alias_update_allowed,
    plan_container_recovery,
    plan_native_recovery,
    verify_existing_native_release_files,
    verify_container_evidence_files,
    verify_native_candidate_files,
)


TAG = "v1.1.0"
REVISION = "a" * 40
HEX_A = "a" * 64
HEX_B = "b" * 64
HEX_C = "c" * 64
HEX_D = "d" * 64
OCI_A = "sha256:" + "1" * 64
OCI_B = "sha256:" + "2" * 64
OCI_C = "sha256:" + "3" * 64
OCI_D = "sha256:" + "4" * 64


def native_evidence() -> dict:
    assets = [
        {"name": "cloudattack_v1.1.0_linux_amd64.tar.gz", "sha256": HEX_A},
        {"name": "checksums.txt", "sha256": HEX_B},
    ]
    return {
        "schema_version": 1,
        "repository": REPOSITORY,
        "tag": TAG,
        "revision": REVISION,
        "candidate_run": {
            "run_id": "47230000000",
            "repository": REPOSITORY,
            "workflow_name": "Release qualification",
            "workflow_path": RELEASE_WORKFLOW,
            "event": "workflow_dispatch",
            "status": "completed",
            "conclusion": "success",
            "head_branch": TAG,
            "head_sha": REVISION,
        },
        "source_tag": {"name": TAG, "peeled_commit": REVISION},
        "qualified_assets": assets,
        "existing_release": {"exists": False, "http_status": 404},
        "attestations": [
            {
                "subject_sha256": item["sha256"],
                "status": "verified",
                "repository": REPOSITORY,
                "workflow_path": RELEASE_WORKFLOW,
                "source_ref": f"refs/tags/{TAG}",
                "predicate_type": "https://slsa.dev/provenance/v1",
            }
            for item in assets
        ],
    }


def container_evidence() -> dict:
    qualified = []
    platforms_by_registry = {}
    for index, arch in enumerate(("amd64", "arm64")):
        config = OCI_A if arch == "amd64" else OCI_B
        executable = HEX_C if arch == "amd64" else HEX_D
        layer = OCI_B if arch == "amd64" else OCI_C
        diff_id = OCI_C if arch == "amd64" else OCI_A
        archive = HEX_A if arch == "amd64" else HEX_B
        qualified.append({
            "architecture": arch,
            "evidence_verified": True,
            "platform": f"linux/{arch}",
            "version": "1.1.0",
            "source_revision": REVISION,
            "license": "LicenseRef-CloudAttack-Community-1.0",
            "config_digest": config,
            "executable_sha256": executable,
            "layer_digests": [layer],
            "rootfs_diff_ids": [diff_id],
            "archive_sha256": archive,
        })
    for registry in ("ghcr", "dockerhub"):
        platform_records = []
        manifest_by_arch = {"amd64": OCI_C, "arm64": OCI_A} if registry == "ghcr" else {"amd64": OCI_B, "arm64": OCI_C}
        for arch in ("amd64", "arm64"):
            item = qualified[0] if arch == "amd64" else qualified[1]
            platform_records.append({
                "architecture": arch,
                "exists": True,
                "status_code": 200,
                "evidence_verified": True,
                "manifest_digest": manifest_by_arch[arch],
                "manifest_size": 1000,
                "manifest_bytes_sha256": manifest_by_arch[arch].removeprefix("sha256:"),
                "manifest_media_type": "application/vnd.oci.image.manifest.v1+json",
                "config_digest": item["config_digest"],
                "config_descriptor_digest": item["config_digest"],
                "platform": item["platform"],
                "layer_digests": [layer],
                "layer_blobs_verified": True,
                "rootfs_diff_ids": item["rootfs_diff_ids"],
                "executable_sha256": item["executable_sha256"],
                "version": "1.1.0",
                "source_revision": REVISION,
                "license": item["license"],
                "verified_archive_sha256": "sha256:" + archive,
            })
        platforms_by_registry[registry] = {
            "platforms": platform_records,
            "index": {
                "exists": True,
                "status_code": 200,
                "evidence_verified": True,
                "index_digest": OCI_A,
                "index_bytes_sha256": OCI_A.removeprefix("sha256:"),
                "manifests": [
                    {"platform": "linux/amd64", "digest": manifest_by_arch["amd64"], "size": 1000, "media_type": "application/vnd.oci.image.manifest.v1+json"},
                    {"platform": "linux/arm64", "digest": manifest_by_arch["arm64"], "size": 1000, "media_type": "application/vnd.oci.image.manifest.v1+json"},
                ],
            },
        }
    return {
        "schema_version": 1,
        "repository": REPOSITORY,
        "tag": TAG,
        "revision": REVISION,
        "qualification_run": {
            "run_id": "47230000001",
            "repository": REPOSITORY,
            "workflow_path": CONTAINER_WORKFLOW,
            "head_sha": REVISION,
            "tag": TAG,
            "status": "completed",
            "conclusion": "success",
        },
        "qualified_platforms": qualified,
        "registries": platforms_by_registry,
    }


class NativeRecoveryTests(unittest.TestCase):
    def test_native_downloaded_asset_digests_are_recomputed(self) -> None:
        evidence = native_evidence()
        with tempfile.TemporaryDirectory(prefix="cloudattack-native-recovery-") as directory:
            root = Path(directory)
            (root / "cloudattack_v1.1.0_linux_amd64.tar.gz").write_bytes(b"qualified executable archive")
            evidence["qualified_assets"][0]["sha256"] = hashlib.sha256(b"qualified executable archive").hexdigest()
            (root / "checksums.txt").write_bytes(b"tampered checksum manifest")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                verify_native_candidate_files(root, evidence)
            (root / "checksums.txt").write_bytes(b"expected checksum manifest")
            evidence["qualified_assets"][1]["sha256"] = hashlib.sha256(b"expected checksum manifest").hexdigest()
            verify_native_candidate_files(root, evidence)

    def test_existing_public_release_assets_are_rehashed(self) -> None:
        evidence = native_evidence()
        evidence["existing_release"] = {
            "exists": True,
            "http_status": 200,
            "assets": [{"name": "checksums.txt", "sha256": HEX_B}],
        }
        with tempfile.TemporaryDirectory(prefix="cloudattack-existing-release-") as directory:
            root = Path(directory)
            (root / "checksums.txt").write_bytes(b"actual old asset")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                verify_existing_native_release_files(root, evidence)
            evidence["existing_release"]["assets"][0]["sha256"] = hashlib.sha256(b"actual old asset").hexdigest()
            verify_existing_native_release_files(root, evidence)

    def test_reuses_verified_attestations_and_reports_missing_release_assets(self) -> None:
        evidence = native_evidence()
        evidence["existing_release"] = {
            "exists": True,
            "http_status": 200,
            "tag_name": TAG,
            "peeled_commit": REVISION,
            "is_draft": False,
            "is_prerelease": False,
            "assets": [{"name": "checksums.txt", "sha256": HEX_B}],
        }
        plan = plan_native_recovery(evidence)
        self.assertEqual(plan["reuse_attestation_sha256"], [HEX_A, HEX_B])
        self.assertEqual(plan["upload_missing_assets"], ["cloudattack_v1.1.0_linux_amd64.tar.gz"])
        self.assertFalse(plan["rebuild_permitted"])
        self.assertTrue(plan["public_changes_require_owner_approval"])

    def test_rejects_conflicting_attestation_identity_and_missing_attestation(self) -> None:
        evidence = native_evidence()
        evidence["attestations"][0]["workflow_path"] = ".github/workflows/other.yml"
        with self.assertRaisesRegex(ValueError, "workflow mismatch"):
            plan_native_recovery(evidence)
        evidence = native_evidence()
        evidence["attestations"].pop()
        with self.assertRaisesRegex(ValueError, "missing or unexpected attestation"):
            plan_native_recovery(evidence)

    def test_rejects_unverifiable_and_conflicting_existing_release_assets(self) -> None:
        evidence = native_evidence()
        evidence["attestations"][0]["status"] = "unverifiable"
        with self.assertRaisesRegex(ValueError, "missing or unverifiable"):
            plan_native_recovery(evidence)
        evidence = native_evidence()
        evidence["existing_release"] = {
            "exists": True,
            "http_status": 200,
            "tag_name": TAG,
            "peeled_commit": REVISION,
            "is_draft": False,
            "is_prerelease": False,
            "assets": [{"name": "checksums.txt", "sha256": HEX_D}],
        }
        with self.assertRaisesRegex(ValueError, "conflicts with qualified bytes"):
            plan_native_recovery(evidence)

    def test_rejects_wrong_candidate_revision(self) -> None:
        evidence = native_evidence()
        evidence["candidate_run"]["head_sha"] = "b" * 40
        with self.assertRaisesRegex(ValueError, "workflow identity"):
            plan_native_recovery(evidence)

    def test_unknown_release_lookup_is_not_treated_as_absence(self) -> None:
        evidence = native_evidence()
        evidence["existing_release"]["http_status"] = 401
        with self.assertRaisesRegex(ValueError, "absence was not confirmed"):
            plan_native_recovery(evidence)


class ContainerRecoveryTests(unittest.TestCase):
    def test_matching_registry_images_and_indexes_are_reusable(self) -> None:
        plan = plan_container_recovery(container_evidence())
        self.assertEqual(plan["registries"]["ghcr"]["reuse_verified_platforms"], ["amd64", "arm64"])
        self.assertTrue(plan["registries"]["dockerhub"]["reuse_verified_index"])
        self.assertFalse(plan["overwrite_permitted"])
        self.assertFalse(plan["public_changes_require_owner_approval"])

    def test_partial_platform_publication_is_explicitly_reconcilable(self) -> None:
        evidence = container_evidence()
        ghcr = evidence["registries"]["ghcr"]
        ghcr["platforms"][1]["exists"] = False
        ghcr["platforms"][1]["status_code"] = 404
        ghcr["index"] = {"exists": False, "status_code": 404}
        plan = plan_container_recovery(evidence)
        self.assertEqual(plan["registries"]["ghcr"]["publish_missing_platforms"], ["arm64"])
        self.assertTrue(plan["registries"]["ghcr"]["create_index_after_both_platforms_verify"])
        self.assertTrue(plan["public_changes_require_owner_approval"])

    def test_registry_errors_are_not_treated_as_missing_tags(self) -> None:
        evidence = container_evidence()
        ghcr = evidence["registries"]["ghcr"]
        ghcr["platforms"][1]["exists"] = False
        ghcr["platforms"][1]["status_code"] = 401
        ghcr["index"] = {"exists": False, "status_code": 404}
        with self.assertRaisesRegex(ValueError, "absence was not confirmed"):
            plan_container_recovery(evidence)

    def test_rejects_wrong_config_manifest_platform_and_layer_identity(self) -> None:
        for key, value, message in (
            ("config_digest", OCI_C, "configuration conflicts"),
            ("platform", "linux/arm64", "platform conflicts"),
            ("rootfs_diff_ids", [OCI_D], "layer blobs or uncompressed DiffIDs conflict"),
        ):
            evidence = container_evidence()
            evidence["registries"]["ghcr"]["platforms"][0][key] = value
            with self.assertRaisesRegex(ValueError, message):
                plan_container_recovery(evidence)

    def test_registry_layer_compression_can_differ_only_with_matching_verified_diffids(self) -> None:
        evidence = container_evidence()
        evidence["registries"]["dockerhub"]["platforms"][0]["layer_digests"] = [OCI_D]
        plan = plan_container_recovery(evidence)
        self.assertEqual(plan["registries"]["dockerhub"]["reuse_verified_platforms"], ["amd64", "arm64"])

    def test_rejects_wrong_executable_revision_and_missing_evidence(self) -> None:
        evidence = container_evidence()
        evidence["registries"]["ghcr"]["platforms"][0]["executable_sha256"] = HEX_D
        with self.assertRaisesRegex(ValueError, "executable conflicts"):
            plan_container_recovery(evidence)
        evidence = container_evidence()
        evidence["qualified_platforms"][1]["evidence_verified"] = False
        with self.assertRaisesRegex(ValueError, "retained qualification evidence"):
            plan_container_recovery(evidence)

    def test_rejects_bad_index_relationship_and_ambiguous_architecture(self) -> None:
        evidence = container_evidence()
        evidence["registries"]["dockerhub"]["index"]["manifests"][0]["digest"] = OCI_D
        with self.assertRaisesRegex(ValueError, "does not reference"):
            plan_container_recovery(evidence)
        evidence = container_evidence()
        evidence["registries"]["ghcr"]["platforms"][1]["platform"] = "linux/amd64"
        with self.assertRaisesRegex(ValueError, "platform conflicts"):
            plan_container_recovery(evidence)

    def test_verifies_raw_registry_manifest_index_and_pulled_oci_archive_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cloudattack-registry-recovery-") as temp:
            root = Path(temp)
            qualified = root / "qualified"
            registry_files = root / "registry"
            qualified.mkdir()
            registry_files.mkdir()
            evidence = {
                "schema_version": 1,
                "repository": REPOSITORY,
                "tag": TAG,
                "revision": REVISION,
                "qualified_platforms": [],
                "registries": {},
            }
            registry_platforms = {"ghcr": [], "dockerhub": []}
            descriptors_by_registry = {"ghcr": [], "dockerhub": []}
            for architecture in ("amd64", "arm64"):
                executable = f"qualified {architecture}".encode()
                layer_buffer = io.BytesIO()
                with tarfile.open(fileobj=layer_buffer, mode="w") as layer_tar:
                    member = tarfile.TarInfo("cloudattack")
                    member.mode = 0o555
                    member.size = len(executable)
                    layer_tar.addfile(member, io.BytesIO(executable))
                layer = layer_buffer.getvalue()
                layer_digest = "sha256:" + hashlib.sha256(layer).hexdigest()
                config = {
                    "architecture": architecture,
                    "os": "linux",
                    "rootfs": {"type": "layers", "diff_ids": [layer_digest]},
                    "config": {
                        "Labels": {
                            "org.opencontainers.image.version": "1.1.0",
                            "org.opencontainers.image.revision": REVISION,
                            "org.opencontainers.image.licenses": "LicenseRef-CloudAttack-Community-1.0",
                        },
                        "Entrypoint": ["/cloudattack"],
                        "User": "65532:65532",
                    },
                }
                config_bytes = json.dumps(config, sort_keys=True, separators=(",", ":")).encode()
                config_digest = "sha256:" + hashlib.sha256(config_bytes).hexdigest()
                identity = {
                    "config_digest": config_digest,
                    "rootfs_diff_ids": [layer_digest],
                    "archive": {"executable_sha256": hashlib.sha256(executable).hexdigest()},
                }
                (qualified / f"container-identity-{architecture}.json").write_text(json.dumps(identity), encoding="utf-8")
                archive_sha = hashlib.sha256(f"qualified archive {architecture}".encode()).hexdigest()
                evidence["qualified_platforms"].append({
                    "architecture": architecture,
                    "evidence_verified": True,
                    "platform": f"linux/{architecture}",
                    "version": "1.1.0",
                    "source_revision": REVISION,
                    "license": "LicenseRef-CloudAttack-Community-1.0",
                    "config_digest": config_digest,
                    "executable_sha256": identity["archive"]["executable_sha256"],
                    "rootfs_diff_ids": [layer_digest],
                    "archive_sha256": archive_sha,
                })
                for registry in ("ghcr", "dockerhub"):
                    repository = "ghcr.io/ic-governance-systems/cloudattack-community" if registry == "ghcr" else "docker.io/cloudattack/cloudattack-community"
                    manifest = {
                        "schemaVersion": 2,
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config_digest, "size": len(config_bytes)},
                        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": layer_digest, "size": len(layer)}],
                    }
                    manifest_bytes = json.dumps(manifest, sort_keys=(registry == "ghcr"), separators=(",", ":")).encode()
                    manifest_digest = "sha256:" + hashlib.sha256(manifest_bytes).hexdigest()
                    raw_name = f"{registry}-{architecture}-manifest.json"
                    raw_path = registry_files / raw_name
                    raw_path.write_bytes(manifest_bytes)
                    archive_name = f"{registry}-{architecture}.oci.tar"
                    archive_path = registry_files / archive_name
                    index_descriptor = {
                        "mediaType": manifest["mediaType"],
                        "digest": manifest_digest,
                        "size": len(manifest_bytes),
                        "annotations": {"org.opencontainers.image.ref.name": f"qualified-{architecture}"},
                    }
                    oci_index = {"schemaVersion": 2, "manifests": [index_descriptor]}
                    with tarfile.open(archive_path, "w") as image:
                        for name, data in (
                            ("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'),
                            ("index.json", json.dumps(oci_index, separators=(",", ":")).encode()),
                            (f"blobs/sha256/{manifest_digest.removeprefix('sha256:')}", manifest_bytes),
                            (f"blobs/sha256/{config_digest.removeprefix('sha256:')}", config_bytes),
                            (f"blobs/sha256/{layer_digest.removeprefix('sha256:')}", layer),
                        ):
                            member = tarfile.TarInfo(name)
                            member.size = len(data)
                            image.addfile(member, io.BytesIO(data))
                    registry_platforms[registry].append({
                        "architecture": architecture,
                        "exists": True,
                        "status_code": 200,
                        "evidence_verified": True,
                        "registry_reference": f"{repository}:{TAG}-{architecture}",
                        "manifest_file": raw_name,
                        "manifest_digest": manifest_digest,
                        "manifest_bytes_sha256": manifest_digest.removeprefix("sha256:"),
                        "manifest_size": len(manifest_bytes),
                        "manifest_media_type": manifest["mediaType"],
                        "config_descriptor_digest": config_digest,
                        "config_digest": config_digest,
                        "platform": f"linux/{architecture}",
                        "layer_digests": [layer_digest],
                        "layer_blobs_verified": True,
                        "rootfs_diff_ids": [layer_digest],
                        "executable_sha256": hashlib.sha256(executable).hexdigest(),
                        "version": "1.1.0",
                        "source_revision": REVISION,
                        "license": "LicenseRef-CloudAttack-Community-1.0",
                        "verified_archive_sha256": "sha256:" + hashlib.sha256(archive_path.read_bytes()).hexdigest(),
                        "archive_source_ref": f"{repository}@{manifest_digest}",
                        "archive_file": archive_name,
                    })
                    descriptors_by_registry[registry].append({
                        "platform": f"linux/{architecture}",
                        "digest": manifest_digest,
                        "size": len(manifest_bytes),
                        "media_type": manifest["mediaType"],
                    })
            for registry in ("ghcr", "dockerhub"):
                repository = "ghcr.io/ic-governance-systems/cloudattack-community" if registry == "ghcr" else "docker.io/cloudattack/cloudattack-community"
                index_json = {
                    "schemaVersion": 2,
                    "mediaType": "application/vnd.oci.image.index.v1+json",
                    "manifests": [
                        {"mediaType": item["media_type"], "digest": item["digest"], "size": item["size"], "platform": {"os": "linux", "architecture": item["platform"].split("/")[1]}}
                        for item in descriptors_by_registry[registry]
                    ],
                }
                index_bytes = json.dumps(index_json, sort_keys=True, separators=(",", ":")).encode()
                index_name = f"{registry}-index.json"
                (registry_files / index_name).write_bytes(index_bytes)
                index_digest = "sha256:" + hashlib.sha256(index_bytes).hexdigest()
                evidence["registries"][registry] = {
                    "repository": repository,
                    "platforms": registry_platforms[registry],
                    "index": {
                        "exists": True,
                        "status_code": 200,
                        "evidence_verified": True,
                        "registry_reference": f"{repository}:{TAG}",
                        "index_file": index_name,
                        "index_digest": index_digest,
                        "index_bytes_sha256": index_digest.removeprefix("sha256:"),
                        "manifests": descriptors_by_registry[registry],
                    },
                }
            evidence["qualification_run"] = {
                "run_id": "47230000001",
                "repository": REPOSITORY,
                "workflow_path": CONTAINER_WORKFLOW,
                "head_sha": REVISION,
                "tag": TAG,
                "status": "completed",
                "conclusion": "success",
            }
            records = {
                architecture: {"image_archive_sha256": item["archive_sha256"]}
                for architecture, item in ((item["architecture"], item) for item in evidence["qualified_platforms"])
            }
            with patch("publication_recovery._CONTAINER_VERIFY_MODULE.verify", return_value=records):
                verify_container_evidence_files(qualified, registry_files, evidence)
            plan = plan_container_recovery(evidence)
            self.assertEqual(plan["decision"], "eligible-for-owner-approved-reconciliation")
            self.assertNotEqual(
                plan["registries"]["ghcr"]["verified_platform_identities"]["amd64"]["manifest_digest"],
                plan["registries"]["dockerhub"]["verified_platform_identities"]["amd64"]["manifest_digest"],
            )

            (registry_files / "ghcr-amd64-manifest.json").write_bytes(b"{}")
            with patch("publication_recovery._CONTAINER_VERIFY_MODULE.verify", return_value=records):
                with self.assertRaisesRegex(ValueError, "manifest digest does not match"):
                    verify_container_evidence_files(qualified, registry_files, evidence)


class AliasControlTests(unittest.TestCase):
    def test_alias_disabled_by_default_and_requires_matching_published_stable_release(self) -> None:
        fields = {
            "stable_tag": TAG,
            "tag_revision": REVISION,
            "published_release_tag": TAG,
            "published_release_revision": REVISION,
            "release_is_draft": False,
            "release_is_prerelease": False,
        }
        self.assertFalse(alias_update_allowed(explicitly_authorized=False, **fields))
        self.assertTrue(alias_update_allowed(explicitly_authorized=True, **fields))
        self.assertFalse(alias_update_allowed(explicitly_authorized=True, **{**fields, "published_release_revision": "b" * 40}))
        self.assertFalse(alias_update_allowed(explicitly_authorized=True, **{**fields, "release_is_draft": True}))
        self.assertFalse(alias_update_allowed(explicitly_authorized=True, **{**fields, "stable_tag": "v1.1.0-rc.1"}))

    def test_release_workflow_alias_is_opt_in_and_checks_published_tag(self) -> None:
        workflow = (Path(__file__).parents[1] / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertRegex(workflow, r"update-major-alias:[\s\S]*?default: false")
        self.assertIn("inputs.update-major-alias && !contains(inputs.release-tag, '-')", workflow)
        self.assertIn("verify-published-release-run.py", workflow)
        self.assertIn("--require-qualified", workflow)
        self.assertIn("find published-release -maxdepth 1 -type f -print0", workflow)
        self.assertIn('[[ "$UPDATE_REQUESTED" == "true" && "$PUBLISH_REQUESTED" == "false" ]]', workflow)
        self.assertIn('gh release view "$RELEASE_TAG"', workflow)
        self.assertIn('gh api --method PATCH "repos/$GITHUB_REPOSITORY/git/refs/tags/$alias"', workflow)
        self.assertIn("major-alias-update-evidence-", workflow)


if __name__ == "__main__":
    unittest.main()
