#!/usr/bin/env python3
"""Verify that the saved container images and SBOMs match their qualification records."""
import argparse
import hashlib
import json
import re
import tarfile
from pathlib import Path

from enrich_runtime_sbom import (
    CLOUDATTACK_LICENSE,
    GO_LICENSE,
    YAML_LICENSE,
    verify_container_image_package,
)
from container_image_identity import archive_identity_matches, index_tar_members, inspect_docker_archive, inspect_oci_archive


ARCHITECTURES = ("amd64", "arm64")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def verify(directory: Path, release_tag: str, revision: str, architectures: tuple[str, ...] = ARCHITECTURES) -> dict[str, dict]:
    if not re.fullmatch(r"v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", release_tag):
        raise ValueError("container release tag is not a supported semantic version")
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("source revision must be a full lowercase Git commit hash")

    verified = {}
    if not architectures or len(set(architectures)) != len(architectures) or any(item not in ARCHITECTURES for item in architectures):
        raise ValueError("container architecture selection is invalid")
    expected_version = release_tag.removeprefix("v")
    for architecture in architectures:
        record_path = directory / f"container-image-{architecture}.json"
        record = json.loads(record_path.read_text(encoding="utf-8"))
        if not isinstance(record, dict):
            raise ValueError(f"{architecture} image qualification record must be an object")
        archive_name = f"cloudattack-image-{architecture}.tar"
        sbom_name = f"image-sbom-{architecture}.spdx.json"
        raw_sbom_name = f"image-sbom-{architecture}.raw.spdx.json"
        identity_name = f"container-identity-{architecture}.json"
        runtime_name = f"container-runtime-identities-{architecture}.json"
        archive = directory / archive_name
        sbom = directory / sbom_name
        raw_sbom = directory / raw_sbom_name
        identity_path = directory / identity_name
        runtime_path = directory / runtime_name
        expected = {
            "schema_version": 1,
            "release_tag": release_tag,
            "source_revision": revision,
            "platform": f"linux/{architecture}",
            "image_reference": f"cloudattack:qualified-{architecture}",
            "image_archive": archive_name,
            "sbom_file": sbom_name,
            "raw_sbom_file": raw_sbom_name,
            "image_identity_file": identity_name,
            "runtime_identities_file": runtime_name,
            "license_spdx_id": CLOUDATTACK_LICENSE,
        }
        if any(record.get(key) != value for key, value in expected.items()):
            raise ValueError(f"{architecture} image qualification identity is inconsistent")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", record.get("docker_image_id", "")):
            raise ValueError(f"{architecture} typed Docker image ID is invalid")
        if not archive.is_file() or sha256(archive) != record.get("image_archive_sha256"):
            raise ValueError(f"{architecture} saved image digest mismatch")
        if not sbom.is_file() or sha256(sbom) != record.get("sbom_sha256"):
            raise ValueError(f"{architecture} SBOM digest mismatch")
        if not raw_sbom.is_file() or sha256(raw_sbom) != record.get("raw_sbom_sha256"):
            raise ValueError(f"{architecture} raw scanner SBOM digest mismatch")
        if not identity_path.is_file() or sha256(identity_path) != record.get("image_identity_sha256"):
            raise ValueError(f"{architecture} typed image identity evidence digest mismatch")
        if not runtime_path.is_file() or sha256(runtime_path) != record.get("runtime_identities_sha256"):
            raise ValueError(f"{architecture} runtime image identity evidence digest mismatch")
        identity = json.loads(identity_path.read_text(encoding="utf-8"))
        if not isinstance(identity, dict):
            raise ValueError(f"{architecture} typed image identity evidence must be an object")
        if identity.get("schema_version") != 1 or identity.get("image_reference") != record["image_reference"] or identity.get("platform") != record["platform"]:
            raise ValueError(f"{architecture} typed image identity does not match its qualification record")
        config_digest = identity.get("config_digest")
        descriptor = identity.get("output_descriptor")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", config_digest or "") or not isinstance(descriptor, dict) or not re.fullmatch(r"sha256:[0-9a-f]{64}", descriptor.get("digest", "")):
            raise ValueError(f"{architecture} image config or output descriptor digest is missing")
        image_id = identity.get("docker_image_id")
        image_id_kind = identity.get("docker_image_id_kind")
        if image_id != record["docker_image_id"] or image_id_kind not in ("config", "manifest", "index"):
            raise ValueError(f"{architecture} Docker image ID type is inconsistent")
        legacy_comparison = identity.get("legacy_config_id_comparison")
        if not isinstance(legacy_comparison, dict) or legacy_comparison.get("docker_inspect_id") != image_id or legacy_comparison.get("archive_config_digest") != config_digest or legacy_comparison.get("equal") != (image_id == config_digest):
            raise ValueError(f"{architecture} legacy image ID/config digest comparison evidence is inconsistent")
        if record.get("docker_image_id_kind") != image_id_kind:
            raise ValueError(f"{architecture} Docker image ID kind differs from its qualification record")
        known_digests = set(identity.get("runtime_image_digests", []))
        if not {config_digest, descriptor["digest"], image_id}.issubset(known_digests):
            raise ValueError(f"{architecture} scanner digest allowlist omits a typed image identity")
        if image_id_kind == "config" and image_id != config_digest:
            raise ValueError(f"{architecture} Docker config identity is inconsistent")
        if image_id_kind in ("manifest", "index") and (image_id != descriptor["digest"] or identity.get("docker_descriptor", {}).get("digest") != image_id):
            raise ValueError(f"{architecture} Docker descriptor identity is inconsistent")
        if descriptor.get("media_type") not in (
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.v2+json",
            "application/vnd.oci.image.index.v1+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
        ):
            raise ValueError(f"{architecture} output descriptor media type is unsupported")
        if image_id_kind == "index":
            platform_manifest = identity.get("selected_platform_manifest")
            if not isinstance(platform_manifest, dict) or platform_manifest.get("platform") != record["platform"] or not re.fullmatch(r"sha256:[0-9a-f]{64}", platform_manifest.get("digest", "")) or platform_manifest["digest"] not in known_digests:
                raise ValueError(f"{architecture} image index lacks its verified platform manifest relationship")
        elif identity.get("selected_platform_manifest") is not None:
            raise ValueError(f"{architecture} non-index image unexpectedly records a platform manifest selection")
        before = identity.get("docker_inspect_before")
        after = identity.get("docker_inspect_after")
        if not isinstance(before, dict) or not isinstance(after, dict):
            raise ValueError(f"{architecture} before/after Docker inspect evidence is missing")
        phase_inspections = identity.get("phase_inspections")
        if not isinstance(phase_inspections, dict) or set(phase_inspections) != {"before", "pre-scan", "post-scan", "after"} or phase_inspections.get("before") != before or phase_inspections.get("after") != after:
            raise ValueError(f"{architecture} image identity phase snapshots are incomplete or inconsistent")
        phase_environments = identity.get("phase_environments")
        if not isinstance(phase_environments, dict) or set(phase_environments) != {"before", "pre-scan", "post-scan", "after"}:
            raise ValueError(f"{architecture} runner/Docker/Buildx phase evidence is incomplete")
        if any(phase_environments[phase] != phase_environments["before"] for phase in ("pre-scan", "post-scan", "after")):
            raise ValueError(f"{architecture} runner/Docker/Buildx environment changed during qualification")
        if identity.get("runner_environment") != phase_environments["before"]:
            raise ValueError(f"{architecture} runner environment summary does not match its before snapshot")
        for phase in ("before", "pre-scan", "post-scan", "after"):
            snapshot = phase_inspections[phase]
            if not isinstance(snapshot, dict):
                raise ValueError(f"{architecture} Docker {phase} inspection snapshot is malformed")
            expected_id = config_digest if image_id_kind == "config" else descriptor["digest"]
            if snapshot.get("id") != expected_id or snapshot.get("image_reference") != record["image_reference"]:
                raise ValueError(f"{architecture} Docker {phase} ID or selected reference is inconsistent")
            if record["image_reference"] not in snapshot.get("repo_tags", []):
                raise ValueError(f"{architecture} Docker {phase} inspection does not retain the expected tag")
            if snapshot.get("os") != "linux" or snapshot.get("architecture") != architecture:
                raise ValueError(f"{architecture} Docker {phase} inspection platform is inconsistent")
            if snapshot.get("rootfs_diff_ids") != identity.get("rootfs_diff_ids"):
                raise ValueError(f"{architecture} Docker {phase} inspection RootFS identity is inconsistent")
            labels = snapshot.get("labels")
            expected_labels = {
                "org.opencontainers.image.version": expected_version,
                "org.opencontainers.image.revision": revision,
                "org.opencontainers.image.licenses": CLOUDATTACK_LICENSE,
            }
            if not isinstance(labels, dict) or any(labels.get(key) != value for key, value in expected_labels.items()) or snapshot.get("user") != "65532:65532" or snapshot.get("entrypoint") != ["/cloudattack"]:
                raise ValueError(f"{architecture} Docker {phase} runtime config labels or non-root identity is inconsistent")
            if snapshot.get("descriptor") != identity.get("docker_descriptor"):
                raise ValueError(f"{architecture} Docker {phase} descriptor identity is inconsistent")
        phase_values = list(phase_inspections.values())
        if any(
            any(snapshot.get(field) != phase_values[0].get(field) for field in ("id", "descriptor", "repo_tags", "repo_digests", "os", "architecture", "rootfs_diff_ids", "labels", "user", "entrypoint"))
            for snapshot in phase_values[1:]
        ):
            raise ValueError(f"{architecture} image identity changed during the qualification window")
        environment = identity.get("runner_environment")
        if not isinstance(environment, dict) or not isinstance(environment.get("runner"), dict) or not isinstance(environment.get("docker"), dict) or not isinstance(environment.get("buildx"), dict):
            raise ValueError(f"{architecture} sanitized runner/Docker/Buildx evidence is missing")
        runner = environment["runner"]
        docker = environment["docker"]
        buildx = environment["buildx"]
        expected_runner_arch = "x86_64" if architecture == "amd64" else "aarch64"
        if runner.get("os") != "Linux" or runner.get("architecture") != expected_runner_arch or not runner.get("github_image_os") or not runner.get("github_image_version") or runner.get("github_runner_arch") not in ("X64", "ARM64"):
            raise ValueError(f"{architecture} runner architecture or image version evidence is missing or inconsistent")
        if not docker.get("client_version") or not docker.get("client_api") or not docker.get("server_version") or not docker.get("server_api") or not docker.get("storage_driver"):
            raise ValueError(f"{architecture} Docker client/server version or storage information is incomplete")
        if "image_store_driver_type" not in docker:
            raise ValueError(f"{architecture} Docker image-store driver evidence is missing")
        if not buildx.get("version") or not buildx.get("driver") or not buildx.get("buildkit_version"):
            raise ValueError(f"{architecture} Buildx/BuildKit version or driver information is incomplete")
        runtime_ids = identity.get("runtime_container_identities")
        expected_cases = {"version": 0, "safe-all": 0, "report-only": 0, "new-or-changed": 1, "all-block": 1, "incomplete-block": 1, "invalid-input": 2}
        if not isinstance(runtime_ids, list) or len(runtime_ids) != len(expected_cases):
            raise ValueError(f"{architecture} runtime container identity evidence is incomplete")
        runtime_file_ids = json.loads(runtime_path.read_text(encoding="utf-8"))
        if runtime_file_ids != runtime_ids or identity.get("runtime_identities_sha256") != record.get("runtime_identities_sha256"):
            raise ValueError(f"{architecture} runtime identity file is not bound to the typed image identity evidence")
        runtime_cases = {item.get("case"): item for item in runtime_ids if isinstance(item, dict)}
        if set(runtime_cases) != set(expected_cases):
            raise ValueError(f"{architecture} runtime container identity cases are missing or duplicated")
        for case, expected_status in expected_cases.items():
            runtime_id = runtime_cases[case].get("container_image_id")
            if runtime_cases[case].get("exit_code") != expected_status or runtime_id not in known_digests:
                raise ValueError(f"{architecture} runtime {case} image ID or exit status is inconsistent")
        sbom_document = json.loads(sbom.read_text(encoding="utf-8"))
        raw_document = json.loads(raw_sbom.read_text(encoding="utf-8"))
        if not isinstance(sbom_document, dict) or not isinstance(raw_document, dict):
            raise ValueError(f"{architecture} SBOM documents must be objects")
        if not isinstance(sbom_document, dict) or sbom_document.get("spdxVersion") != "SPDX-2.3" or not sbom_document.get("SPDXID"):
            raise ValueError(f"{architecture} SBOM is not a valid SPDX JSON document")
        if not isinstance(raw_document, dict) or raw_document.get("spdxVersion") != "SPDX-2.3" or not raw_document.get("SPDXID"):
            raise ValueError(f"{architecture} raw scanner SBOM is not a valid SPDX JSON document")
        with tarfile.open(archive, "r:") as image:
            archive_names = set(index_tar_members(image))
        if "oci-layout" in archive_names or "index.json" in archive_names:
            archive_details = inspect_oci_archive(archive, config_digest, expected_version, revision, architecture, record["image_reference"])
        else:
            archive_details = inspect_docker_archive(archive, record["image_reference"], config_digest, expected_version, revision, architecture)
        executable_sha256 = archive_details["executable_sha256"]
        if not archive_identity_matches(identity.get("archive"), archive_details):
            raise ValueError(f"{architecture} saved archive does not match its independent typed image identity evidence")
        if identity.get("rootfs_diff_ids") != identity.get("archive", {}).get("layer_diff_ids"):
            raise ValueError(f"{architecture} Docker RootFS DiffIDs do not match saved archive layers")
        raw_container = next((item for item in raw_document.get("packages", []) if isinstance(item, dict) and item.get("name") == "cloudattack"), None)
        reviewed_container = next((item for item in sbom_document.get("packages", []) if isinstance(item, dict) and item.get("name") == "cloudattack"), None)
        if raw_container != reviewed_container or raw_document.get("relationships") != sbom_document.get("relationships") or raw_document.get("files") != sbom_document.get("files"):
            raise ValueError(f"{architecture} reviewed SBOM changed scanner container identity, relationships, or file evidence")
        for document, description in ((raw_document, "raw scanner"), (sbom_document, "reviewed")):
            try:
                verify_container_image_package(
                    document,
                    version=expected_version,
                    image_reference=record["image_reference"],
                    architecture=architecture,
                    executable_sha256=executable_sha256,
                    verified_image_identity=identity,
                )
            except ValueError as error:
                raise ValueError(f"{architecture} {description} SBOM container identity is invalid: {error}") from None
        sbom_packages = sbom_document.get("packages")
        raw_packages = raw_document.get("packages")
        if not isinstance(sbom_packages, list) or not isinstance(raw_packages, list) or any(not isinstance(item, dict) for item in sbom_packages + raw_packages):
            raise ValueError(f"{architecture} SBOM package inventory is missing or malformed")
        packages = {item.get("name"): item for item in sbom_packages}
        required = {
            "cloudattack-community": (CLOUDATTACK_LICENSE, CLOUDATTACK_LICENSE),
            "gopkg.in/yaml.v3": (YAML_LICENSE, YAML_LICENSE),
            "stdlib": (GO_LICENSE, GO_LICENSE),
        }
        if any(name not in packages or (packages[name].get("licenseDeclared"), packages[name].get("licenseConcluded")) != licenses for name, licenses in required.items()):
            raise ValueError(f"{architecture} container SBOM runtime licence metadata is incomplete")
        for name, version in (("cloudattack-community", f"v{expected_version}"), ("gopkg.in/yaml.v3", "v3.0.1")):
            raw_matches = [item for item in raw_packages if item.get("name") == name]
            if len(raw_matches) != 1 or raw_matches[0].get("versionInfo") != version or packages[name].get("versionInfo") != version:
                raise ValueError(f"{architecture} raw and reviewed SBOM identity differs for {name}")
        raw_go = [item for item in raw_packages if item.get("name") == "stdlib"]
        if len(raw_go) != 1 or raw_go[0].get("versionInfo") != packages["stdlib"].get("versionInfo"):
            raise ValueError(f"{architecture} raw and reviewed SBOM Go runtime versions differ")
        licensing_info = [item for item in sbom_document.get("hasExtractedLicensingInfos", []) if item.get("licenseId") == CLOUDATTACK_LICENSE]
        if len(licensing_info) != 1 or licensing_info[0].get("extractedText") != Path("LICENSE").read_text(encoding="utf-8"):
            raise ValueError(f"{architecture} custom Community licence text is missing from the SBOM")
        annotations = sbom_document.get("annotations", [])
        identity_tokens = (
            record["source_revision"],
            identity["config_digest"],
            descriptor["digest"],
            record["docker_image_id"],
            f"(type {image_id_kind})",
            record["image_archive_sha256"],
            record["raw_sbom_sha256"],
        )
        if not any(
            all(token in item.get("comment", "") for token in identity_tokens)
            for item in annotations
        ):
            raise ValueError(f"{architecture} container SBOM is not correlated to source, image, image archive, and raw SBOM")
        verified[architecture] = record
    return verified


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--architecture", choices=ARCHITECTURES, action="append")
    args = parser.parse_args()
    try:
        images = verify(args.directory, args.tag, args.revision, tuple(args.architecture or ARCHITECTURES))
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise SystemExit(f"container qualification artifact verification failed: {error}") from None
    for architecture, record in images.items():
        print(f"{architecture}={record['docker_image_id']}")


if __name__ == "__main__":
    main()
