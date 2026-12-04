#!/usr/bin/env python3
"""Offline decision checks for digest-bound release recovery runbooks.

This module never contacts a registry or GitHub and never performs publication.
It validates normalized evidence collected independently by the documented
recovery procedure, then reports which missing objects may be reconciled.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.machinery
import importlib.util
import json
import re
import sys
from pathlib import Path, PurePosixPath, PureWindowsPath
from container_image_identity import inspect_oci_archive

_CONTAINER_VERIFY_PATH = Path(__file__).with_name("verify-container-artifacts.py")
_CONTAINER_VERIFY_LOADER = importlib.machinery.SourceFileLoader("publication_recovery_container_verify", str(_CONTAINER_VERIFY_PATH))
_CONTAINER_VERIFY_SPEC = importlib.util.spec_from_loader(_CONTAINER_VERIFY_LOADER.name, _CONTAINER_VERIFY_LOADER)
assert _CONTAINER_VERIFY_SPEC is not None
_CONTAINER_VERIFY_MODULE = importlib.util.module_from_spec(_CONTAINER_VERIFY_SPEC)
_CONTAINER_VERIFY_LOADER.exec_module(_CONTAINER_VERIFY_MODULE)
from typing import Any


REPOSITORY = "ic-governance-systems/cloudattack-community"
RELEASE_WORKFLOW = ".github/workflows/release.yml"
CONTAINER_WORKFLOW = ".github/workflows/container.yml"
ARCHITECTURES = ("amd64", "arm64")
HEX_SHA256 = re.compile(r"^[0-9a-f]{64}$")
GIT_SHA = re.compile(r"^[0-9a-f]{40}$")
OCI_SHA256 = re.compile(r"^sha256:[0-9a-f]{64}$")
SEMVER = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")


def _fail(message: str) -> None:
    raise ValueError(message)


def _require(condition: bool, message: str) -> None:
    if not condition:
        _fail(message)


def _unique_map(records: Any, name_key: str, label: str) -> dict[str, dict]:
    _require(isinstance(records, list), f"{label} must be a list")
    result: dict[str, dict] = {}
    for record in records:
        _require(isinstance(record, dict) and isinstance(record.get(name_key), str), f"{label} contains a malformed entry")
        key = record[name_key]
        _require(key not in result, f"{label} contains duplicate {key}")
        result[key] = record
    return result


def plan_native_recovery(evidence: dict[str, Any]) -> dict[str, Any]:
    """Validate exact source, candidate, release assets, and existing attestations."""
    _require(evidence.get("schema_version") == 1, "native recovery evidence schema is unsupported")
    tag = evidence.get("tag")
    revision = evidence.get("revision")
    _require(isinstance(tag, str) and SEMVER.fullmatch(tag) is not None, "native recovery requires a stable semantic tag")
    _require(isinstance(revision, str) and GIT_SHA.fullmatch(revision) is not None, "native recovery source revision is invalid")
    _require(evidence.get("repository") == REPOSITORY, "native recovery repository identity mismatch")
    run = evidence.get("candidate_run")
    _require(isinstance(run, dict), "native recovery candidate run evidence is missing")
    expected_run = {
        "repository": REPOSITORY,
        "workflow_name": "Release qualification",
        "workflow_path": RELEASE_WORKFLOW,
        "event": "workflow_dispatch",
        "status": "completed",
        "conclusion": "success",
        "head_branch": tag,
        "head_sha": revision,
    }
    _require(all(run.get(key) == value for key, value in expected_run.items()), "native recovery candidate workflow identity or result mismatch")
    _require(isinstance(run.get("run_id"), str) and run["run_id"].isdigit(), "native recovery candidate run ID is invalid")
    source_tag = evidence.get("source_tag")
    _require(isinstance(source_tag, dict) and source_tag.get("name") == tag and source_tag.get("peeled_commit") == revision, "native recovery source tag does not resolve to the approved revision")

    expected_assets = _unique_map(evidence.get("qualified_assets"), "name", "qualified assets")
    _require(expected_assets, "qualified asset inventory is empty")
    for name, asset in expected_assets.items():
        _require(name and PurePosixPath(name).name == name and PureWindowsPath(name).name == name and not name.startswith("."), f"qualified asset name is unsafe: {name}")
        _require(isinstance(asset.get("sha256"), str) and HEX_SHA256.fullmatch(asset["sha256"]) is not None, f"qualified asset digest is invalid: {name}")

    release = evidence.get("existing_release")
    _require(isinstance(release, dict) and isinstance(release.get("exists"), bool), "existing release state is missing")
    existing_assets: dict[str, dict] = {}
    if release["exists"]:
        _require(release.get("http_status") == 200, "existing GitHub Release state was not confirmed with HTTP 200")
    else:
        _require(release.get("http_status") == 404, "GitHub Release absence was not confirmed with HTTP 404")
    if release["exists"]:
        _require(release.get("tag_name") == tag and release.get("peeled_commit") == revision, "existing release tag or source revision conflicts")
        _require(release.get("is_draft") is False and release.get("is_prerelease") is False, "existing release is draft or prerelease")
        existing_assets = _unique_map(release.get("assets"), "name", "existing release assets")
        extras = sorted(set(existing_assets) - set(expected_assets))
        _require(not extras, f"existing release contains unexpected assets: {', '.join(extras)}")
        for name, asset in existing_assets.items():
            _require(asset.get("sha256") == expected_assets[name]["sha256"], f"existing release asset conflicts with qualified bytes: {name}")

    attestations = _unique_map(evidence.get("attestations"), "subject_sha256", "attestations")
    expected_digests = {asset["sha256"] for asset in expected_assets.values()}
    _require(set(attestations) == expected_digests, "native recovery has missing or unexpected attestation subjects")
    for digest, attestation in attestations.items():
        _require(attestation.get("status") == "verified", f"attestation for sha256:{digest} is missing or unverifiable")
        _require(attestation.get("repository") == REPOSITORY, f"attestation repository mismatch for sha256:{digest}")
        _require(attestation.get("workflow_path") == RELEASE_WORKFLOW, f"attestation workflow mismatch for sha256:{digest}")
        _require(attestation.get("source_ref") == f"refs/tags/{tag}", f"attestation source ref mismatch for sha256:{digest}")
        _require(attestation.get("predicate_type") == "https://slsa.dev/provenance/v1", f"attestation predicate is unexpected for sha256:{digest}")

    missing_assets = sorted(set(expected_assets) - set(existing_assets))
    return {
        "schema_version": 1,
        "decision": "eligible-for-owner-approved-reconciliation",
        "repository": REPOSITORY,
        "tag": tag,
        "revision": revision,
        "candidate_run_id": run["run_id"],
        "qualified_assets": {name: expected_assets[name]["sha256"] for name in sorted(expected_assets)},
        "reuse_attestation_sha256": sorted(expected_digests),
        "upload_missing_assets": missing_assets,
        "public_changes_require_owner_approval": bool(missing_assets) or not release["exists"],
        "rebuild_permitted": False,
        "overwrite_permitted": False,
    }


def _valid_digest(value: Any) -> bool:
    return isinstance(value, str) and OCI_SHA256.fullmatch(value) is not None


def plan_container_recovery(evidence: dict[str, Any]) -> dict[str, Any]:
    """Compare registry observations to qualified platform image evidence.

    Registry manifest digests are intentionally registry-specific. The digest
    of the exact config blob, ordered layer descriptors, rootfs DiffIDs,
    executable digest, version/revision and platform must match qualification.
    """
    _require(evidence.get("schema_version") == 1, "container recovery evidence schema is unsupported")
    tag, revision = evidence.get("tag"), evidence.get("revision")
    _require(isinstance(tag, str) and SEMVER.fullmatch(tag) is not None, "container recovery requires a stable semantic tag")
    _require(isinstance(revision, str) and GIT_SHA.fullmatch(revision) is not None, "container recovery source revision is invalid")
    _require(evidence.get("repository") == REPOSITORY, "container recovery repository identity mismatch")
    run = evidence.get("qualification_run")
    _require(isinstance(run, dict), "container qualification run evidence is missing")
    _require(
        run.get("repository") == REPOSITORY
        and run.get("workflow_path") == CONTAINER_WORKFLOW
        and run.get("head_sha") == revision
        and run.get("tag") == tag
        and run.get("status") == "completed"
        and run.get("conclusion") == "success"
        and isinstance(run.get("run_id"), str)
        and run["run_id"].isdigit(),
        "container qualification run is missing, unsuccessful, or bound to different source",
    )
    qualified = _unique_map(evidence.get("qualified_platforms"), "architecture", "qualified platforms")
    _require(set(qualified) == set(ARCHITECTURES), "both qualified container architectures are required")
    expected_version = tag[1:]
    for architecture, item in qualified.items():
        _require(item.get("evidence_verified") is True, f"{architecture} retained qualification evidence is not verified")
        _require(item.get("platform") == f"linux/{architecture}", f"{architecture} qualified platform mismatch")
        _require(item.get("version") == expected_version and item.get("source_revision") == revision, f"{architecture} qualified image version or revision mismatch")
        _require(item.get("license") == "LicenseRef-CloudAttack-Community-1.0", f"{architecture} qualified licence identity mismatch")
        _require(_valid_digest(item.get("config_digest")), f"{architecture} config_digest is invalid")
        value = item.get("executable_sha256")
        _require(isinstance(value, str) and HEX_SHA256.fullmatch(value) is not None, f"{architecture} executable_sha256 is invalid")
        values = item.get("rootfs_diff_ids")
        _require(isinstance(values, list) and values and all(_valid_digest(value) for value in values), f"{architecture} rootfs_diff_ids are missing or invalid")
        _require(isinstance(item.get("archive_sha256"), str) and HEX_SHA256.fullmatch(item["archive_sha256"]) is not None, f"{architecture} retained image archive digest is invalid")

    registries = evidence.get("registries")
    _require(isinstance(registries, dict) and set(registries) == {"ghcr", "dockerhub"}, "both configured registries must be assessed")
    plans: dict[str, Any] = {}
    any_public_change = False
    for registry, state in registries.items():
        _require(isinstance(state, dict), f"{registry} registry evidence is malformed")
        platforms = _unique_map(state.get("platforms"), "architecture", f"{registry} platform observations")
        _require(set(platforms) == set(ARCHITECTURES), f"{registry} must report AMD64 and ARM64 tag states")
        missing: list[str] = []
        manifest_digests: dict[str, str] = {}
        for architecture, observed in platforms.items():
            expected = qualified[architecture]
            _require(isinstance(observed.get("exists"), bool), f"{registry} {architecture} tag state is unknown")
            if not observed["exists"]:
                _require(observed.get("status_code") == 404, f"{registry} {architecture} tag absence was not confirmed with HTTP 404")
                missing.append(architecture)
                continue
            _require(observed.get("status_code") == 200, f"{registry} {architecture} tag state was not confirmed with HTTP 200")
            _require(observed.get("evidence_verified") is True, f"{registry} {architecture} pulled manifest evidence is missing or unverified")
            _require(_valid_digest(observed.get("manifest_digest")), f"{registry} {architecture} manifest digest is invalid or mistyped")
            _require(observed.get("manifest_bytes_sha256") == observed["manifest_digest"].removeprefix("sha256:"), f"{registry} {architecture} raw manifest bytes do not match their typed manifest digest")
            _require(isinstance(observed.get("manifest_size"), int) and observed["manifest_size"] > 0, f"{registry} {architecture} manifest size is missing")
            _require(observed.get("manifest_media_type") in (
                "application/vnd.oci.image.manifest.v1+json",
                "application/vnd.docker.distribution.manifest.v2+json",
            ), f"{registry} {architecture} reference is not a platform manifest")
            _require(observed.get("config_descriptor_digest") == expected["config_digest"], f"{registry} {architecture} manifest config descriptor conflicts with qualification")
            _require(observed.get("config_digest") == expected["config_digest"], f"{registry} {architecture} image configuration conflicts with qualification")
            _require(observed.get("platform") == expected["platform"], f"{registry} {architecture} image platform conflicts with qualification")
            layer_digests = observed.get("layer_digests")
            _require(isinstance(layer_digests, list) and len(layer_digests) == len(expected["rootfs_diff_ids"]) and all(_valid_digest(value) for value in layer_digests), f"{registry} {architecture} layer descriptors are missing or invalid")
            _require(observed.get("layer_blobs_verified") is True and observed.get("rootfs_diff_ids") == expected["rootfs_diff_ids"], f"{registry} {architecture} layer blobs or uncompressed DiffIDs conflict with qualification")
            _require(observed.get("executable_sha256") == expected["executable_sha256"], f"{registry} {architecture} executable conflicts with qualification")
            _require(observed.get("version") == expected_version and observed.get("source_revision") == revision, f"{registry} {architecture} image metadata conflicts with qualification")
            _require(observed.get("license") == expected["license"], f"{registry} {architecture} licence metadata conflicts with qualification")
            _require(_valid_digest(observed.get("verified_archive_sha256")), f"{registry} {architecture} verified pull/export archive digest is missing")
            manifest_digests[architecture] = observed["manifest_digest"]

        index = state.get("index")
        _require(isinstance(index, dict) and isinstance(index.get("exists"), bool), f"{registry} multi-platform index state is unknown")
        if index.get("exists") is True:
            _require(index.get("status_code") == 200, f"{registry} index state was not confirmed with HTTP 200")
        else:
            _require(index.get("status_code") == 404, f"{registry} index absence was not confirmed with HTTP 404")
        if index["exists"]:
            _require(index.get("evidence_verified") is True and _valid_digest(index.get("index_digest")), f"{registry} index evidence is missing or invalid")
            _require(index.get("index_bytes_sha256") == index["index_digest"].removeprefix("sha256:"), f"{registry} raw index bytes do not match their typed index digest")
            descriptors = _unique_map(index.get("manifests"), "platform", f"{registry} index descriptors")
            _require(set(descriptors) == {"linux/amd64", "linux/arm64"}, f"{registry} index platform set is incorrect")
            for architecture in ARCHITECTURES:
                _require(architecture in manifest_digests, f"{registry} index exists but its {architecture} platform tag is missing")
                descriptor = descriptors[f"linux/{architecture}"]
                _require(descriptor.get("digest") == manifest_digests[architecture], f"{registry} index descriptor does not reference its verified {architecture} manifest")
                _require(descriptor.get("size") == platforms[architecture].get("manifest_size"), f"{registry} index descriptor size differs from its raw platform manifest")
                _require(descriptor.get("media_type") in (
                    "application/vnd.oci.image.manifest.v1+json",
                    "application/vnd.docker.distribution.manifest.v2+json",
                ), f"{registry} index descriptor media type is invalid")
        plans[registry] = {
            "reuse_verified_platforms": sorted(set(ARCHITECTURES) - set(missing)),
            "publish_missing_platforms": sorted(missing),
            "verified_platform_identities": {
                architecture: {
                    "manifest_digest": platforms[architecture]["manifest_digest"],
                    "config_digest": qualified[architecture]["config_digest"],
                    "executable_sha256": qualified[architecture]["executable_sha256"],
                    "rootfs_diff_ids": qualified[architecture]["rootfs_diff_ids"],
                }
                for architecture in ARCHITECTURES
                if architecture in manifest_digests
            },
            "reuse_verified_index": bool(index["exists"]),
            "verified_index_digest": index.get("index_digest") if index["exists"] else None,
            "create_index_after_both_platforms_verify": not index["exists"],
        }
        any_public_change = any_public_change or bool(missing) or not index["exists"]
    return {
        "schema_version": 1,
        "decision": "eligible-for-owner-approved-reconciliation",
        "tag": tag,
        "revision": revision,
        "qualification_run_id": run["run_id"],
        "public_changes_require_owner_approval": any_public_change,
        "registries": plans,
        "rebuild_permitted": False,
        "overwrite_permitted": False,
    }


def verify_native_candidate_files(directory: Path, evidence: dict[str, Any]) -> None:
    """Bind each native recovery inventory digest to the downloaded run artifact."""
    root = directory.resolve(strict=True)
    for item in evidence.get("qualified_assets", []):
        name = item.get("name") if isinstance(item, dict) else None
        _require(isinstance(name, str) and name and PurePosixPath(name).name == name and PureWindowsPath(name).name == name, "qualified asset name is unsafe")
        path = root / name
        _require(path.is_file() and not path.is_symlink(), f"qualified run asset is missing or is a symlink: {name}")
        digest = _file_sha256(path)
        _require(digest == item.get("sha256"), f"downloaded candidate artifact digest mismatch: {name}")


def verify_existing_native_release_files(directory: Path, evidence: dict[str, Any]) -> None:
    """Hash every downloaded asset in the pre-existing public release."""
    release = evidence.get("existing_release", {})
    if release.get("exists") is not True:
        return
    root = directory.resolve(strict=True)
    for item in release.get("assets", []):
        name = item.get("name") if isinstance(item, dict) else None
        _require(isinstance(name, str) and PurePosixPath(name).name == name and PureWindowsPath(name).name == name, "existing release asset name is unsafe")
        path = root / name
        _require(path.is_file() and not path.is_symlink(), f"downloaded existing release asset is missing or is a symlink: {name}")
        _require(_file_sha256(path) == item.get("sha256"), f"downloaded existing release asset digest mismatch: {name}")


def _safe_evidence_file(root: Path, value: Any, label: str) -> Path:
    _require(isinstance(value, str) and value, f"{label} path is missing")
    relative = Path(value)
    _require("\\" not in value and ":" not in value and not relative.is_absolute() and ".." not in PurePosixPath(value).parts and ".." not in PureWindowsPath(value).parts, f"{label} path is unsafe")
    path = root / relative
    cursor = root
    for part in relative.parts:
        cursor = cursor / part
        _require(not cursor.is_symlink(), f"{label} path contains a symlink")
    _require(path.is_file(), f"{label} file is missing")
    resolved = path.resolve(strict=True)
    _require(resolved.is_relative_to(root), f"{label} path escapes the evidence directory")
    return resolved


def _file_sha256(path: Path, maximum_bytes: int | None = None) -> str:
    if maximum_bytes is not None:
        _require(path.stat().st_size <= maximum_bytes, f"evidence file exceeds the {maximum_bytes}-byte limit: {path.name}")
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def verify_container_evidence_files(qualified_directory: Path, evidence_directory: Path, evidence: dict[str, Any]) -> None:
    """Independently verify qualification bundles and raw registry identity files."""
    from_directory = qualified_directory.resolve(strict=True)
    verified_records = _CONTAINER_VERIFY_MODULE.verify(from_directory, evidence["tag"], evidence["revision"])
    qualified = {item["architecture"]: item for item in evidence.get("qualified_platforms", []) if isinstance(item, dict)}
    _require(set(qualified) == set(ARCHITECTURES), "qualified platform evidence is incomplete")
    for architecture in ARCHITECTURES:
        record = verified_records[architecture]
        identity = json.loads((from_directory / f"container-identity-{architecture}.json").read_text(encoding="utf-8"))
        archive_identity = identity.get("archive")
        item = qualified[architecture]
        expected = {
            "evidence_verified": True,
            "platform": f"linux/{architecture}",
            "version": evidence["tag"].removeprefix("v"),
            "source_revision": evidence["revision"],
            "license": "LicenseRef-CloudAttack-Community-1.0",
            "config_digest": identity.get("config_digest"),
            "rootfs_diff_ids": identity.get("rootfs_diff_ids"),
            "executable_sha256": archive_identity.get("executable_sha256") if isinstance(archive_identity, dict) else None,
            "archive_sha256": record.get("image_archive_sha256"),
        }
        _require(all(item.get(key) == value for key, value in expected.items()), f"{architecture} qualified-platform evidence differs from the independently verified artifact bundle")

    root = evidence_directory.resolve(strict=True)
    _require(isinstance(evidence.get("registries"), dict), "registry evidence is missing")
    for registry, state in evidence["registries"].items():
        repository = state.get("repository") if isinstance(state, dict) else None
        if registry == "ghcr":
            _require(repository == "ghcr.io/ic-governance-systems/cloudattack-community", "GHCR repository identity mismatch")
        elif registry == "dockerhub":
            _require(isinstance(repository, str) and re.fullmatch(r"docker\.io/[a-z0-9][a-z0-9_-]*/cloudattack-community", repository) is not None, "Docker Hub repository identity is malformed")
        else:
            _fail(f"unexpected registry in recovery evidence: {registry}")
        platforms = _unique_map(state.get("platforms"), "architecture", f"{registry} platform observations")
        for architecture, observed in platforms.items():
            if observed.get("exists") is not True:
                continue
            _require(observed.get("registry_reference") == f"{repository}:{evidence['tag']}-{architecture}", f"{registry} {architecture} reference is not the expected immutable platform tag")
            manifest_path = _safe_evidence_file(root, observed.get("manifest_file"), f"{registry} {architecture} raw platform manifest")
            archive_path = _safe_evidence_file(root, observed.get("archive_file"), f"{registry} {architecture} pulled OCI archive")
            raw_manifest = manifest_path.read_bytes()
            _require(0 < len(raw_manifest) <= 4 * 1024 * 1024, f"{registry} {architecture} raw manifest size is invalid")
            manifest_digest = "sha256:" + hashlib.sha256(raw_manifest).hexdigest()
            _require(observed.get("manifest_digest") == manifest_digest and observed.get("manifest_bytes_sha256") == manifest_digest.removeprefix("sha256:"), f"{registry} {architecture} manifest digest does not match its raw bytes")
            try:
                manifest = json.loads(raw_manifest)
            except json.JSONDecodeError:
                _fail(f"{registry} {architecture} raw platform manifest is invalid JSON")
            media_type = manifest.get("mediaType") if isinstance(manifest, dict) else None
            _require(isinstance(manifest, dict) and manifest.get("schemaVersion") == 2, f"{registry} {architecture} raw image manifest schema is unsupported")
            _require(media_type in (
                "application/vnd.oci.image.manifest.v1+json",
                "application/vnd.docker.distribution.manifest.v2+json",
            ), f"{registry} {architecture} raw platform manifest media type is unsupported")
            _require(observed.get("manifest_media_type") == media_type, f"{registry} {architecture} manifest media type mismatch")
            config_descriptor = manifest.get("config") if isinstance(manifest, dict) else None
            layers = manifest.get("layers") if isinstance(manifest, dict) else None
            _require(isinstance(config_descriptor, dict) and isinstance(layers, list), f"{registry} {architecture} manifest lacks config/layer descriptors")
            _require(config_descriptor.get("mediaType") in (
                "application/vnd.oci.image.config.v1+json",
                "application/vnd.docker.container.image.v1+json",
            ), f"{registry} {architecture} config descriptor media type is unsupported")
            descriptor_digests = [layer.get("digest") for layer in layers if isinstance(layer, dict)]
            _require(len(descriptor_digests) == len(layers) and observed.get("config_descriptor_digest") == config_descriptor.get("digest"), f"{registry} {architecture} manifest config descriptor evidence mismatch")
            _require(observed.get("layer_digests") == descriptor_digests, f"{registry} {architecture} manifest layer descriptor evidence mismatch")
            _require(observed.get("manifest_size") == len(raw_manifest), f"{registry} {architecture} manifest size does not match raw bytes")
            _require(observed.get("archive_source_ref") == f"{repository}@{manifest_digest}", f"{registry} {architecture} archive was not pulled by the exact platform manifest digest")
            expected_platform = qualified[architecture]
            inspected = inspect_oci_archive(
                archive_path,
                expected_platform["config_digest"],
                evidence["tag"].removeprefix("v"),
                evidence["revision"],
                architecture,
                f"cloudattack:qualified-{architecture}",
            )
            _require(inspected.get("config_digest") == config_descriptor.get("digest"), f"{registry} {architecture} registry manifest and pulled config relationship differs")
            _require(inspected.get("layer_digests") == descriptor_digests, f"{registry} {architecture} pulled layer blobs differ from manifest descriptors")
            _require(inspected.get("config_size") == config_descriptor.get("size"), f"{registry} {architecture} config descriptor size differs from verified config bytes")
            _require(inspected.get("layer_sizes") == [layer.get("size") for layer in layers], f"{registry} {architecture} layer descriptor sizes differ from verified layer blobs")
            _require(inspected.get("layer_media_types") == [layer.get("mediaType") for layer in layers], f"{registry} {architecture} layer media types differ from verified layer blobs")
            _require(inspected.get("layer_diff_ids") == expected_platform["rootfs_diff_ids"], f"{registry} {architecture} uncompressed layer identity differs from qualified image")
            _require(inspected.get("executable_sha256") == expected_platform["executable_sha256"], f"{registry} {architecture} embedded executable differs from qualified image")
            _require(observed.get("config_digest") == inspected["config_digest"], f"{registry} {architecture} normalized config digest differs from pulled image evidence")
            _require(observed.get("rootfs_diff_ids") == inspected["layer_diff_ids"], f"{registry} {architecture} normalized DiffID evidence differs from pulled image")
            _require(observed.get("executable_sha256") == inspected["executable_sha256"], f"{registry} {architecture} normalized executable evidence differs from pulled image")
            _require(observed.get("verified_archive_sha256") == inspected["archive_sha256"], f"{registry} {architecture} pulled OCI archive digest mismatch")
            _require(observed.get("layer_blobs_verified") is True, f"{registry} {architecture} layer verification is not recorded")

        index = state.get("index")
        if isinstance(index, dict) and index.get("exists") is True:
            _require(index.get("registry_reference") == f"{repository}:{evidence['tag']}", f"{registry} index reference is not the expected immutable release tag")
            index_path = _safe_evidence_file(root, index.get("index_file"), f"{registry} raw platform index")
            raw_index = index_path.read_bytes()
            _require(0 < len(raw_index) <= 4 * 1024 * 1024, f"{registry} raw index size is invalid")
            index_digest = "sha256:" + hashlib.sha256(raw_index).hexdigest()
            _require(index.get("index_digest") == index_digest and index.get("index_bytes_sha256") == index_digest.removeprefix("sha256:"), f"{registry} index digest does not match its raw bytes")
            try:
                parsed_index = json.loads(raw_index)
            except json.JSONDecodeError:
                _fail(f"{registry} raw index is invalid JSON")
            descriptors = parsed_index.get("manifests") if isinstance(parsed_index, dict) else None
            _require(isinstance(descriptors, list), f"{registry} raw index has no manifest list")
            _require(parsed_index.get("mediaType") in (
                "application/vnd.oci.image.index.v1+json",
                "application/vnd.docker.distribution.manifest.list.v2+json",
            ), f"{registry} raw index media type is unsupported")
            _require(parsed_index.get("schemaVersion") == 2, f"{registry} raw index schema is unsupported")
            normalized = _unique_map(index.get("manifests"), "platform", f"{registry} normalized index descriptors")
            seen_platforms: set[str] = set()
            expected_digests = {item["architecture"]: item.get("manifest_digest") for item in platforms.values() if item.get("exists") is True}
            for descriptor in descriptors:
                platform = descriptor.get("platform") if isinstance(descriptor, dict) else None
                _require(isinstance(platform, dict), f"{registry} index descriptor platform is missing")
                name = f"{platform.get('os')}/{platform.get('architecture')}"
                _require(name in ("linux/amd64", "linux/arm64") and name not in seen_platforms, f"{registry} index contains unexpected or duplicate platform {name}")
                seen_platforms.add(name)
                architecture = name.split("/", 1)[1]
                _require(descriptor.get("digest") == expected_digests.get(architecture), f"{registry} index does not reference its verified {architecture} platform manifest")
                normalized_descriptor = normalized.get(name)
                expected_media = platforms[architecture].get("manifest_media_type")
                _require(
                    isinstance(normalized_descriptor, dict)
                    and normalized_descriptor.get("digest") == descriptor.get("digest")
                    and normalized_descriptor.get("media_type") == descriptor.get("mediaType") == expected_media,
                    f"{registry} normalized index evidence differs from the raw {architecture} descriptor",
                )
            _require(seen_platforms == {"linux/amd64", "linux/arm64"}, f"{registry} index platform set is incomplete")
            _require(set(normalized) == seen_platforms, f"{registry} normalized index has unexpected platform descriptors")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("native", "container"))
    parser.add_argument("--evidence", type=Path, required=True, help="reviewed normalized evidence JSON")
    parser.add_argument("--candidate-dir", type=Path, help="downloaded native qualified artifact directory")
    parser.add_argument("--existing-release-dir", type=Path, help="downloaded assets from an existing public GitHub Release")
    parser.add_argument("--qualified-container-dir", type=Path, help="downloaded, independently qualified container artifact directory")
    parser.add_argument("--registry-evidence-dir", type=Path, help="directory containing pulled OCI archives and raw registry manifests/indexes")
    parser.add_argument("--output", type=Path, help="write the non-publishing recovery plan here")
    args = parser.parse_args()
    try:
        evidence = json.loads(args.evidence.read_text(encoding="utf-8"))
        if not isinstance(evidence, dict):
            raise ValueError("recovery evidence must be a JSON object")
        if args.kind == "native":
            if args.candidate_dir is None:
                raise ValueError("native recovery requires --candidate-dir for local SHA-256 verification")
            verify_native_candidate_files(args.candidate_dir, evidence)
            if evidence.get("existing_release", {}).get("exists") is True:
                if args.existing_release_dir is None:
                    raise ValueError("an existing GitHub Release requires --existing-release-dir for asset digest verification")
                verify_existing_native_release_files(args.existing_release_dir, evidence)
            plan = plan_native_recovery(evidence)
        else:
            if args.qualified_container_dir is None or args.registry_evidence_dir is None:
                raise ValueError("container recovery requires --qualified-container-dir and --registry-evidence-dir")
            verify_container_evidence_files(args.qualified_container_dir, args.registry_evidence_dir, evidence)
            plan = plan_container_recovery(evidence)
        rendered = json.dumps(plan, indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.write_text(rendered, encoding="utf-8", newline="\n")
        else:
            sys.stdout.write(rendered)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise SystemExit(f"publication recovery preflight failed: {error}") from None


def alias_update_allowed(*, explicitly_authorized: bool, stable_tag: str, tag_revision: str, published_release_tag: str | None, published_release_revision: str | None, release_is_draft: bool, release_is_prerelease: bool) -> bool:
    """Return whether an explicit alias request targets a published stable tag."""
    return (
        explicitly_authorized
        and isinstance(stable_tag, str)
        and SEMVER.fullmatch(stable_tag) is not None
        and GIT_SHA.fullmatch(tag_revision or "") is not None
        and published_release_tag == stable_tag
        and published_release_revision == tag_revision
        and release_is_draft is False
        and release_is_prerelease is False
    )


if __name__ == "__main__":
    main()
