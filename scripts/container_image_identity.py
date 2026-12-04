#!/usr/bin/env python3
"""Capture and verify typed container image identities and archive contents."""
import argparse
import gzip
import hashlib
import json
import os
import re
import subprocess
import tarfile
from io import BytesIO
from pathlib import Path, PurePosixPath


MAX_ARCHIVE = 512 * 1024 * 1024
MAX_CONFIG = 1024 * 1024
MAX_LAYER = 512 * 1024 * 1024
MAX_EXPANDED = 512 * 1024 * 1024
MAX_TAR_ENTRIES = 100_000
HEX = re.compile(r"sha256:[0-9a-f]{64}\Z")
PLATFORMS = {"amd64": "x86_64", "arm64": "aarch64"}
MANIFEST_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}
INDEX_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
IMAGE_LABELS = {
    "org.opencontainers.image.version",
    "org.opencontainers.image.revision",
    "org.opencontainers.image.licenses",
}


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            value.update(block)
    return "sha256:" + value.hexdigest()


def safe_member(name: str) -> bool:
    path = PurePosixPath(name)
    return bool(name) and not path.is_absolute() and ".." not in path.parts


def index_tar_members(tar: tarfile.TarFile) -> dict[str, list[tarfile.TarInfo]]:
    members: dict[str, list[tarfile.TarInfo]] = {}
    for index, member in enumerate(tar):
        if index >= MAX_TAR_ENTRIES:
            raise ValueError("container archive exceeds the 100,000 member verification limit")
        if not safe_member(member.name):
            raise ValueError("container archive contains an unsafe member path")
        members.setdefault(member.name, []).append(member)
    return members


def read_tar_file(tar: tarfile.TarFile, members: dict[str, list[tarfile.TarInfo]], name: str, limit: int) -> bytes:
    if not safe_member(name):
        raise ValueError("container archive contains an unsafe member path")
    matching = members.get(name, [])
    if len(matching) != 1:
        raise ValueError("container archive member is missing or duplicated")
    member = matching[0]
    if not member.isfile() or member.size > limit:
        raise ValueError("container archive member is invalid or oversized")
    stream = tar.extractfile(member)
    if stream is None:
        raise ValueError("container archive member is unreadable")
    data = stream.read(limit + 1)
    if len(data) > limit or len(data) != member.size:
        raise ValueError("container archive member is truncated or oversized")
    return data


def unpack_layer(data: bytes) -> tuple[bytes, bytes]:
    """Return uncompressed layer tar bytes and its executable bytes, if present."""
    try:
        if data.startswith(b"\x1f\x8b"):
            with gzip.GzipFile(fileobj=BytesIO(data), mode="rb") as compressed:
                expanded = compressed.read(MAX_EXPANDED + 1)
        else:
            expanded = data
    except (OSError, EOFError) as error:
        raise ValueError(f"container layer compression is invalid: {error}") from None
    if len(expanded) > MAX_EXPANDED:
        raise ValueError("container expanded layer exceeds the verification limit")
    executable = []
    try:
        with tarfile.open(fileobj=BytesIO(expanded), mode="r:") as layer:
            for index, member in enumerate(layer):
                if index >= MAX_TAR_ENTRIES:
                    raise ValueError("container layer exceeds the entry limit")
                if member.size < 0:
                    raise ValueError("container layer contains an invalid member size")
                name = member.name.removeprefix("./")
                if name == "cloudattack":
                    if not member.isfile() or member.size > 128 * 1024 * 1024:
                        raise ValueError("container executable layer member is invalid or oversized")
                    stream = layer.extractfile(member)
                    if stream is None:
                        raise ValueError("container executable layer member is unreadable")
                    executable.append(stream.read(128 * 1024 * 1024 + 1))
                    if len(executable[-1]) > 128 * 1024 * 1024:
                        raise ValueError("container executable exceeds the verification limit")
    except tarfile.TarError as error:
        raise ValueError(f"container layer is not a valid tar archive: {error}") from None
    return expanded, executable[0] if len(executable) == 1 else b"" if not executable else b"!duplicate!"


def validate_config(config_bytes: bytes, expected_config_digest: str, version: str, revision: str, architecture: str) -> tuple[dict, str]:
    if not HEX.fullmatch(expected_config_digest) or digest(config_bytes) != expected_config_digest:
        raise ValueError(
            f"archive configuration digest mismatch: expected {expected_config_digest!r}, actual {digest(config_bytes)!r}"
        )
    try:
        config = json.loads(config_bytes)
    except json.JSONDecodeError as error:
        raise ValueError(f"container configuration JSON is invalid: {error}") from None
    if not isinstance(config, dict):
        raise ValueError("container configuration root must be an object")
    if config.get("os") != "linux" or config.get("architecture") != architecture:
        raise ValueError("container configuration platform does not match the expected operating system and architecture")
    runtime = config.get("config") or {}
    if not isinstance(runtime, dict):
        raise ValueError("container runtime configuration is malformed")
    labels = runtime.get("Labels") or {}
    if not isinstance(labels, dict):
        raise ValueError("container labels are malformed")
    expected_labels = {
        "org.opencontainers.image.version": version,
        "org.opencontainers.image.revision": revision,
        "org.opencontainers.image.licenses": "LicenseRef-CloudAttack-Community-1.0",
    }
    if set(labels) != IMAGE_LABELS:
        raise ValueError("container image contains unexpected or missing identity labels")
    if any(labels.get(key) != value for key, value in expected_labels.items()):
        raise ValueError("container identity labels do not match the expected release and licence")
    if runtime.get("Entrypoint") != ["/cloudattack"] or runtime.get("User") != "65532:65532":
        raise ValueError("container entrypoint or non-root user is unexpected")
    rootfs = config.get("rootfs")
    diff_ids = rootfs.get("diff_ids") if isinstance(rootfs, dict) else None
    if not isinstance(diff_ids, list) or not diff_ids or any(not isinstance(x, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", x) for x in diff_ids):
        raise ValueError("container configuration has no valid root filesystem DiffID list")
    return config, diff_ids


def inspect_docker_archive(archive_path: Path, expected_reference: str, expected_config_digest: str | None, version: str, revision: str, architecture: str) -> dict:
    """Validate a `docker save` archive; its Config field identifies config bytes."""
    try:
        if archive_path.stat().st_size > MAX_ARCHIVE:
            raise ValueError("saved container image exceeds the 512 MiB verification limit")
        with tarfile.open(archive_path, "r:") as image:
            members = index_tar_members(image)
            manifest_bytes = read_tar_file(image, members, "manifest.json", 1024 * 1024)
            manifests = json.loads(manifest_bytes)
            if not isinstance(manifests, list) or len(manifests) != 1 or not isinstance(manifests[0], dict):
                raise ValueError("Docker archive must contain exactly one selected image")
            manifest = manifests[0]
            if manifest.get("RepoTags") != [expected_reference]:
                raise ValueError("Docker archive tag does not match the expected immutable image reference")
            config_path = manifest.get("Config")
            layers = manifest.get("Layers")
            if not isinstance(config_path, str) or not safe_member(config_path) or not config_path.startswith("blobs/sha256/"):
                raise ValueError("Docker archive configuration path is invalid")
            if not isinstance(layers, list) or not layers or len(layers) > 32 or any(not isinstance(item, str) for item in layers) or len(set(layers)) != len(layers):
                raise ValueError("Docker archive layer inventory is invalid or ambiguous")
            config_component = config_path.removeprefix("blobs/sha256/")
            config_hex = config_component.removesuffix(".json")
            if not re.fullmatch(r"[0-9a-f]{64}", config_hex):
                raise ValueError("Docker archive configuration path does not contain a SHA-256 digest")
            config_digest = f"sha256:{config_hex}"
            if expected_config_digest is not None and config_digest != expected_config_digest:
                raise ValueError("Docker archive configuration path does not match the expected config digest")
            config_bytes = read_tar_file(image, members, config_path, MAX_CONFIG)
            config, expected_diff_ids = validate_config(config_bytes, config_digest, version, revision, architecture)
            allowed_config_paths = {
                f"blobs/sha256/{config_digest.removeprefix('sha256:')}",
                f"blobs/sha256/{config_digest.removeprefix('sha256:')}.json",
            }
            if config_path not in allowed_config_paths:
                raise ValueError("Docker archive configuration path does not identify its config digest")
            if len(layers) != len(expected_diff_ids):
                raise ValueError("Docker archive layer count does not match the configuration DiffIDs")
            observed_diff_ids = []
            executables = []
            expanded_total = 0
            for name in layers:
                layer_data = read_tar_file(image, members, name, MAX_LAYER)
                expanded, executable = unpack_layer(layer_data)
                if executable == b"!duplicate!":
                    raise ValueError("container layer contains duplicate root /cloudattack entries")
                expanded_total += len(expanded)
                if expanded_total > MAX_EXPANDED:
                    raise ValueError("Docker image expanded layers exceed the verification limit")
                observed_diff_ids.append(digest(expanded))
                if executable:
                    executables.append(executable)
            if observed_diff_ids != expected_diff_ids:
                raise ValueError("Docker archive layer DiffIDs do not match its configuration")
            if len(executables) != 1:
                raise ValueError("Docker archive must contain exactly one root /cloudattack executable")
            return {
                "archive_format": "docker-archive",
                "archive_sha256": sha256_file(archive_path),
                "archive_manifest_sha256": digest(manifest_bytes),
                "config_path": config_path,
                "config_digest": config_digest,
                "layer_diff_ids": observed_diff_ids,
                "executable_sha256": hashlib.sha256(executables[0]).hexdigest(),
                "os": config["os"],
                "architecture": config["architecture"],
            }
    except (tarfile.TarError, KeyError, OSError, json.JSONDecodeError) as error:
        raise ValueError(f"Docker image archive is malformed: {error}") from None


def _oci_blob(tar: tarfile.TarFile, members: dict[str, list[tarfile.TarInfo]], descriptor: dict, limit: int) -> tuple[str, bytes]:
    if not isinstance(descriptor, dict):
        raise ValueError("OCI archive descriptor is malformed")
    blob_digest = descriptor.get("digest")
    if not isinstance(blob_digest, str) or not HEX.fullmatch(blob_digest):
        raise ValueError("OCI archive descriptor digest is missing or unsupported")
    name = f"blobs/sha256/{blob_digest.removeprefix('sha256:')}"
    data = read_tar_file(tar, members, name, limit)
    if digest(data) != blob_digest or descriptor.get("size") != len(data):
        raise ValueError("OCI archive blob does not match its descriptor digest and size")
    return blob_digest, data


def inspect_oci_archive(archive_path: Path, expected_config_digest: str | None, version: str, revision: str, architecture: str, expected_reference: str) -> dict:
    """Validate an OCI image-layout archive and all descriptor relationships."""
    try:
        if archive_path.stat().st_size > MAX_ARCHIVE:
            raise ValueError("OCI image archive exceeds the 512 MiB verification limit")
        with tarfile.open(archive_path, "r:") as image:
            members = index_tar_members(image)
            layout = json.loads(read_tar_file(image, members, "oci-layout", 4096))
            if not isinstance(layout, dict) or layout.get("imageLayoutVersion") != "1.0.0":
                raise ValueError("OCI archive layout version is unsupported")
            index_bytes = read_tar_file(image, members, "index.json", 1024 * 1024)
            index = json.loads(index_bytes)
            if not isinstance(index, dict) or index.get("schemaVersion") != 2 or not isinstance(index.get("manifests"), list):
                raise ValueError("OCI archive index is invalid")
            if any(not isinstance(item, dict) for item in index["manifests"]):
                raise ValueError("OCI archive index contains a malformed descriptor")
            descriptors = index["manifests"]
            choices = [
                item for item in descriptors
                if isinstance(item.get("platform"), dict)
                and item["platform"].get("architecture") == architecture
                and item["platform"].get("os") == "linux"
            ]
            # Docker 28's `docker save` OCI layout can contain a single
            # platform descriptor without a `platform` extension. In that
            # unambiguous case, validate the platform from the referenced
            # manifest's exact config blob below. Never infer a platform when
            # the root index contains multiple descriptors.
            if not choices and len(descriptors) == 1 and descriptors[0].get("platform") is None:
                choices = descriptors
            elif len(descriptors) > 1 and any(item.get("platform") is None for item in descriptors):
                raise ValueError("OCI archive index has ambiguous descriptors without platform metadata")
            if len(choices) != 1:
                raise ValueError("OCI archive must contain exactly one descriptor for the requested platform")
            index_descriptor = choices[0]
            annotations = index_descriptor.get("annotations") or {}
            if not isinstance(annotations, dict):
                raise ValueError("OCI platform descriptor annotations are malformed")
            expected_tag = expected_reference.rsplit(":", 1)[1]
            archived_name = annotations.get("io.containerd.image.name")
            archived_tag = annotations.get("org.opencontainers.image.ref.name")
            if archived_name is not None and archived_name not in (expected_reference, f"docker.io/library/{expected_reference}"):
                raise ValueError("OCI archive image-name annotation does not match the selected image reference")
            if archived_tag is not None and archived_tag != expected_tag:
                raise ValueError("OCI archive reference-name annotation does not match the selected image tag")
            index_digest, manifest_bytes = _oci_blob(image, members, index_descriptor, MAX_CONFIG)
            if index_descriptor.get("mediaType") not in MANIFEST_TYPES:
                raise ValueError("OCI platform descriptor does not reference an image manifest")
            manifest = json.loads(manifest_bytes)
            if not isinstance(manifest, dict) or manifest.get("schemaVersion") != 2 or manifest.get("mediaType") != index_descriptor.get("mediaType"):
                raise ValueError("OCI image manifest is invalid")
            config_descriptor = manifest.get("config")
            if not isinstance(config_descriptor, dict) or config_descriptor.get("mediaType") not in ("application/vnd.oci.image.config.v1+json", "application/vnd.docker.container.image.v1+json"):
                raise ValueError("OCI image manifest configuration media type is unsupported")
            config_digest, config_bytes = _oci_blob(image, members, config_descriptor, MAX_CONFIG)
            if expected_config_digest is not None and config_digest != expected_config_digest:
                raise ValueError("OCI image manifest config descriptor does not match the expected configuration digest")
            config, expected_diff_ids = validate_config(config_bytes, config_digest, version, revision, architecture)
            layers = manifest.get("layers")
            if not isinstance(layers, list) or not layers or len(layers) > 32 or len(layers) != len(expected_diff_ids):
                raise ValueError("OCI image manifest layer inventory does not match its configuration")
            observed_diff_ids = []
            layer_digests = []
            layer_sizes = []
            layer_media_types = []
            executables = []
            expanded_total = 0
            for descriptor in layers:
                if not isinstance(descriptor, dict) or descriptor.get("mediaType") not in (
                    "application/vnd.oci.image.layer.v1.tar",
                    "application/vnd.oci.image.layer.v1.tar+gzip",
                    "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "application/vnd.docker.image.rootfs.diff.tar",
                ):
                    raise ValueError("OCI image layer media type is unsupported")
                layer_digest, compressed = _oci_blob(image, members, descriptor, MAX_LAYER)
                layer_digests.append(layer_digest)
                layer_sizes.append(descriptor["size"])
                layer_media_types.append(descriptor["mediaType"])
                expanded, executable = unpack_layer(compressed)
                if executable == b"!duplicate!":
                    raise ValueError("OCI layer contains duplicate root /cloudattack entries")
                expanded_total += len(expanded)
                if expanded_total > MAX_EXPANDED:
                    raise ValueError("OCI image expanded layers exceed the verification limit")
                observed_diff_ids.append(digest(expanded))
                if executable:
                    executables.append(executable)
            if observed_diff_ids != expected_diff_ids:
                raise ValueError("OCI layer DiffIDs do not match the configuration rootfs")
            docker_manifest_sha256 = None
            if "manifest.json" in members:
                docker_manifest_bytes = read_tar_file(image, members, "manifest.json", 1024 * 1024)
                docker_manifests = json.loads(docker_manifest_bytes)
                if not isinstance(docker_manifests, list) or len(docker_manifests) != 1 or not isinstance(docker_manifests[0], dict):
                    raise ValueError("OCI archive compatibility manifest must select exactly one image")
                docker_manifest = docker_manifests[0]
                if docker_manifest.get("RepoTags") != [expected_reference]:
                    raise ValueError("OCI archive compatibility manifest tag does not match the selected image reference")
                config_path = docker_manifest.get("Config")
                expected_config_paths = {
                    f"blobs/sha256/{config_digest.removeprefix('sha256:')}",
                    f"blobs/sha256/{config_digest.removeprefix('sha256:')}.json",
                }
                if config_path not in expected_config_paths:
                    raise ValueError("OCI archive compatibility manifest config path does not match its config descriptor")
                docker_layers = docker_manifest.get("Layers")
                if not isinstance(docker_layers, list) or len(docker_layers) != len(expected_diff_ids) or len(set(docker_layers)) != len(docker_layers):
                    raise ValueError("OCI archive compatibility manifest layers do not match its config DiffIDs")
                for layer_path, expected_diff_id in zip(docker_layers, expected_diff_ids):
                    raw_layer = read_tar_file(image, members, layer_path, MAX_LAYER)
                    expanded_layer, _ = unpack_layer(raw_layer)
                    if digest(expanded_layer) != expected_diff_id:
                        raise ValueError("OCI archive compatibility manifest layer does not match the OCI layer DiffID")
                docker_manifest_sha256 = digest(docker_manifest_bytes)
            if len(executables) != 1:
                raise ValueError("OCI image must contain exactly one root /cloudattack executable")
            return {
                "archive_format": "oci-layout",
                "archive_sha256": sha256_file(archive_path),
                "index_sha256": digest(index_bytes),
                "index_size": len(index_bytes),
                "docker_compat_manifest_sha256": docker_manifest_sha256,
                "platform_manifest_digest": index_digest,
                "platform_manifest_media_type": index_descriptor.get("mediaType"),
                "platform_manifest_size": index_descriptor.get("size"),
                "config_digest": config_digest,
                "config_size": len(config_bytes),
                "layer_digests": layer_digests,
                "layer_sizes": layer_sizes,
                "layer_media_types": layer_media_types,
                "layer_diff_ids": observed_diff_ids,
                "executable_sha256": hashlib.sha256(executables[0]).hexdigest(),
                "os": config["os"],
                "architecture": config["architecture"],
            }
    except (tarfile.TarError, KeyError, OSError, json.JSONDecodeError) as error:
        raise ValueError(f"OCI image archive is malformed: {error}") from None


def _digest(value: object, field: str) -> str:
    if not isinstance(value, str) or not HEX.fullmatch(value):
        raise ValueError(f"{field} is missing or is not a sha256 digest")
    return value


def archive_identity_matches(qualified: object, observed: object) -> bool:
    """Compare retained archive evidence, allowing only the pre-size OCI schema."""
    if not isinstance(qualified, dict) or not isinstance(observed, dict):
        return False
    missing = set(observed) - set(qualified)
    legacy_oci_size = (
        missing == {"platform_manifest_size"}
        and observed.get("archive_format") == "oci-layout"
        and isinstance(observed.get("platform_manifest_size"), int)
        and observed.get("platform_manifest_size", 0) > 0
    )
    if missing and not legacy_oci_size:
        return False
    if set(qualified) - set(observed):
        return False
    return all(observed.get(key) == value for key, value in qualified.items())


def validate_image_identity(build_metadata: dict, before: dict, after: dict, archive: dict, *, image_reference: str, architecture: str) -> dict:
    """Bind Buildx descriptor, Docker inspection, archive, and runtime platform."""
    if architecture not in PLATFORMS or image_reference != f"cloudattack:qualified-{architecture}":
        raise ValueError("expected image reference does not match the target platform")
    if not all(isinstance(obj, dict) for obj in (build_metadata, before, after, archive)):
        raise ValueError("image identity evidence is missing or malformed")
    reported_config_digest = build_metadata.get("containerimage.config.digest")
    if reported_config_digest is None:
        config_digest = _digest(archive.get("config_digest"), "saved archive config digest")
        for label, snapshot in (("before", before), ("after", after)):
            inspected_descriptor = snapshot.get("descriptor")
            if not isinstance(inspected_descriptor, dict):
                raise ValueError(f"Buildx config digest is absent and Docker inspect {label} has no output descriptor relationship")
            if (
                inspected_descriptor.get("digest") != build_metadata.get("containerimage.digest")
                or inspected_descriptor.get("media_type") != (build_metadata.get("containerimage.descriptor") or {}).get("mediaType")
                or inspected_descriptor.get("size") != (build_metadata.get("containerimage.descriptor") or {}).get("size")
            ):
                raise ValueError(f"Buildx config digest is absent and Docker inspect {label} does not identify the exact output descriptor")
    else:
        config_digest = _digest(reported_config_digest, "Buildx config digest")
    build_digest = _digest(build_metadata.get("containerimage.digest"), "Buildx output digest")
    descriptor = build_metadata.get("containerimage.descriptor")
    if not isinstance(descriptor, dict):
        raise ValueError("Buildx output descriptor evidence is missing")
    descriptor_digest = _digest(descriptor.get("digest"), "Buildx descriptor digest")
    descriptor_type = descriptor.get("mediaType")
    if descriptor_digest != build_digest or descriptor_type not in (MANIFEST_TYPES | INDEX_TYPES):
        raise ValueError("Buildx digest and output descriptor are inconsistent")
    if descriptor_digest == config_digest:
        raise ValueError("container image identity is ambiguous: config and output descriptor digests collide")
    annotations = descriptor.get("annotations") or {}
    if not isinstance(annotations, dict):
        raise ValueError("Buildx output descriptor annotations are malformed")
    if annotations.get("config.digest") not in (None, config_digest):
        raise ValueError("Buildx descriptor config annotation does not match its config digest")
    if not isinstance(descriptor.get("size"), int) or descriptor["size"] <= 0:
        raise ValueError("Buildx output descriptor size is invalid")
    if archive.get("config_digest") != config_digest:
        raise ValueError("saved archive configuration does not match the verified config digest")
    if archive.get("os") != "linux" or archive.get("architecture") != architecture:
        raise ValueError("saved archive platform does not match the requested target")
    if archive.get("archive_format") == "oci-layout":
        # Docker 28 may reserialize BuildKit's OCI manifest into an OCI-layout
        # index during `docker save`. Keep those descriptor digests typed and
        # separate; the archive parser verifies index -> manifest -> exact
        # config/layer blobs, while config digest and ordered DiffIDs bind the
        # exported image contents to the captured Buildx/Docker image.
        archive_manifest = _digest(archive.get("platform_manifest_digest"), "OCI archive platform manifest digest")
        if archive.get("platform_manifest_media_type") not in MANIFEST_TYPES:
            raise ValueError("OCI archive platform manifest media type is unsupported")
        if descriptor_type in INDEX_TYPES:
            archive_index_digest = _digest(archive.get("index_sha256"), "OCI archive index digest")
            if archive_index_digest != descriptor_digest:
                raise ValueError("OCI archive index digest does not match the Buildx output index descriptor")
            if archive.get("index_size") != descriptor.get("size"):
                raise ValueError("OCI archive index size does not match the Buildx output index descriptor")
        elif reported_config_digest is None and archive_manifest != descriptor_digest:
            raise ValueError("Buildx config digest is absent and OCI archive manifest does not match the output descriptor")
        if descriptor_type in INDEX_TYPES and archive_manifest == descriptor_digest:
            raise ValueError("OCI archive platform manifest digest is ambiguously reported as the Buildx index digest")
    elif archive.get("archive_format") != "docker-archive":
        raise ValueError("saved container archive format is unsupported")

    identity_ids = set()
    for label, snapshot in (("before", before), ("after", after)):
        inspect_id = _digest(snapshot.get("id"), f"Docker inspect {label} ID")
        if snapshot.get("image_reference") != image_reference or image_reference not in snapshot.get("repo_tags", []):
            raise ValueError(f"Docker inspect {label} evidence does not resolve the expected image reference")
        if snapshot.get("os") != "linux" or snapshot.get("architecture") != architecture:
            raise ValueError(f"Docker inspect {label} platform does not match the requested target")
        if snapshot.get("config_digest") not in (None, config_digest):
            raise ValueError(f"Docker inspect {label} config digest disagrees with Buildx output")
        inspect_descriptor = snapshot.get("descriptor")
        if inspect_descriptor is not None:
            if not isinstance(inspect_descriptor, dict):
                raise ValueError(f"Docker inspect {label} descriptor is malformed")
            inspect_descriptor_digest = _digest(inspect_descriptor.get("digest"), f"Docker inspect {label} descriptor digest")
            if inspect_descriptor_digest != descriptor_digest or inspect_descriptor.get("media_type") != descriptor_type:
                raise ValueError(f"Docker inspect {label} descriptor does not match the Buildx output descriptor")
            if inspect_descriptor.get("size") != descriptor.get("size"):
                raise ValueError(f"Docker inspect {label} descriptor size does not match the Buildx output descriptor")
        if inspect_id == config_digest:
            identity_kind = "config"
        elif inspect_id == descriptor_digest and inspect_descriptor is not None:
            identity_kind = "manifest" if descriptor_type in MANIFEST_TYPES else "index"
        else:
            raise ValueError(
                f"Docker inspect {label} ID {inspect_id} has no typed relationship to config {config_digest} or descriptor {descriptor_digest}"
            )
        if inspect_id not in (config_digest, descriptor_digest):
            raise ValueError(f"Docker inspect {label} ID {inspect_id} is not a recognized config or output descriptor digest")
        if descriptor_type in INDEX_TYPES:
            manifests = snapshot.get("manifests")
            matching = [item for item in manifests or [] if isinstance(item, dict) and item.get("platform") == f"linux/{architecture}"]
            if len(matching) != 1:
                raise ValueError(f"Docker inspect {label} image index does not identify exactly one requested platform manifest")
        repo_digests = snapshot.get("repo_digests", [])
        if not isinstance(repo_digests, list):
            raise ValueError(f"Docker inspect {label} RepoDigests field is malformed")
        for reference in repo_digests:
            if not isinstance(reference, str) or "@" not in reference or reference.rsplit("@", 1)[1] not in (config_digest, descriptor_digest):
                raise ValueError(f"Docker inspect {label} RepoDigest is not related to the captured config or output descriptor")
        identity_ids.add(inspect_id)
        snapshot["id_kind"] = identity_kind
    if before.get("id") != after.get("id") or before.get("descriptor") != after.get("descriptor") or before.get("repo_tags") != after.get("repo_tags") or before.get("repo_digests") != after.get("repo_digests") or before.get("rootfs_diff_ids") != after.get("rootfs_diff_ids"):
        raise ValueError("tested image identity changed between pre-runtime inspection and archive export")
    if archive.get("layer_diff_ids") != before.get("rootfs_diff_ids"):
        raise ValueError("saved archive layers do not match the inspected image RootFS DiffIDs")
    if before.get("rootfs_diff_ids") != after.get("rootfs_diff_ids"):
        raise ValueError("Docker image RootFS identity changed during qualification")
    selected_manifest = None
    if descriptor_type in INDEX_TYPES:
        selected_manifest = next(item for item in after["manifests"] if item.get("platform") == f"linux/{architecture}")
        if archive.get("archive_format") == "oci-layout" and selected_manifest.get("digest") != archive.get("platform_manifest_digest"):
            raise ValueError("OCI archive platform manifest digest does not match the Docker selected platform manifest")
    scanner_identity = {config_digest, descriptor_digest, *identity_ids}
    if selected_manifest:
        platform_manifest_digest = _digest(selected_manifest.get("digest"), "platform manifest digest")
        if platform_manifest_digest == descriptor_digest:
            raise ValueError("container image identity is ambiguous: index and platform manifest digests collide")
        scanner_identity.add(platform_manifest_digest)
    return {
        "schema_version": 1,
        "image_reference": image_reference,
        "platform": f"linux/{architecture}",
        "config_digest": config_digest,
        "output_descriptor": {"digest": descriptor_digest, "media_type": descriptor_type, "size": descriptor.get("size")},
        "docker_image_id": after["id"],
        "docker_image_id_kind": after["id_kind"],
        "legacy_config_id_comparison": {
            "comparison": "docker-inspect-id versus archive config digest",
            "docker_inspect_id": after["id"],
            "archive_config_digest": archive.get("config_digest"),
            "equal": after["id"] == archive.get("config_digest"),
            "interpretation": "equal identifiers" if after["id"] == archive.get("config_digest") else "different typed identifiers; validated through Buildx descriptor and config digest relationships",
        },
        "docker_descriptor": after.get("descriptor"),
        "docker_inspect_before": before,
        "docker_inspect_after": after,
        "selected_platform_manifest": selected_manifest,
        "repo_digests": after.get("repo_digests", []),
        "repo_tags": after.get("repo_tags", []),
        "rootfs_diff_ids": after.get("rootfs_diff_ids", []),
        "os": after.get("os"),
        "architecture": after.get("architecture"),
        "archive": archive,
        "runtime_image_digests": sorted(scanner_identity),
    }


def _docker_snapshot(image_reference: str) -> dict:
    result = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{json .}}", image_reference],
        check=True, capture_output=True, text=True, timeout=30,
    )
    inspected = json.loads(result.stdout)
    if not isinstance(inspected, dict):
        raise ValueError("Docker image inspect response must be an object")
    descriptor = inspected.get("Descriptor")
    manifests = inspected.get("Manifests") or []
    safe_manifests = []
    for item in manifests:
        if isinstance(item, dict):
            platform = item.get("Platform") or {}
            descriptor_item = item.get("Descriptor") or item
            safe_manifests.append({
                "digest": descriptor_item.get("digest") or descriptor_item.get("Digest"),
                "media_type": descriptor_item.get("mediaType") or descriptor_item.get("MediaType"),
                "size": descriptor_item.get("size") or descriptor_item.get("Size"),
                "platform": f"{platform.get('OS') or platform.get('os')}/{platform.get('Architecture') or platform.get('architecture')}",
            })
    rootfs = inspected.get("RootFS") or {}
    config = inspected.get("Config") or {}
    labels = config.get("Labels") or {}
    if not isinstance(labels, dict) or set(labels) != IMAGE_LABELS:
        raise ValueError("Docker image contains unexpected or missing identity labels")
    result = {
        "id": inspected.get("Id"),
        "image_reference": image_reference,
        "repo_tags": sorted(inspected.get("RepoTags") or []),
        "repo_digests": sorted(inspected.get("RepoDigests") or []),
        "os": inspected.get("Os"),
        "architecture": inspected.get("Architecture"),
        "variant": inspected.get("Variant"),
        "rootfs_type": rootfs.get("Type"),
        "rootfs_diff_ids": rootfs.get("Layers"),
        "labels": {key: labels[key] for key in sorted(IMAGE_LABELS)},
        "user": config.get("User"),
        "entrypoint": config.get("Entrypoint"),
        "descriptor": None,
        "manifests": safe_manifests,
    }
    if isinstance(descriptor, dict):
        result["descriptor"] = {
            "digest": descriptor.get("digest") or descriptor.get("Digest"),
            "media_type": descriptor.get("mediaType") or descriptor.get("MediaType"),
            "size": descriptor.get("size") or descriptor.get("Size"),
        }
    return result


def _runtime_info() -> dict:
    version = json.loads(subprocess.check_output(["docker", "version", "--format", "{{json .}}"], text=True, timeout=30))
    info = json.loads(subprocess.check_output(["docker", "info", "--format", "{{json .}}"], text=True, timeout=30))
    buildx_version = subprocess.check_output(["docker", "buildx", "version"], text=True, timeout=30).strip()
    inspect = subprocess.check_output(["docker", "buildx", "inspect", "--bootstrap"], text=True, timeout=120)
    parsed = {}
    for line in inspect.splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        normalized = key.strip()
        if normalized in ("Name", "Driver"):
            parsed[normalized.lower()] = value.strip()
        elif normalized in ("BuildKit", "BuildKit version"):
            parsed["buildkit_version"] = value.strip()
    client = version.get("Client", {})
    server = version.get("Server", {})
    return {
        "runner": {
            "os": subprocess.check_output(["uname", "-s"], text=True).strip(),
            "architecture": subprocess.check_output(["uname", "-m"], text=True).strip(),
            "github_image_os": os.environ.get("ImageOS"),
            "github_image_version": os.environ.get("ImageVersion"),
            "github_runner_arch": os.environ.get("RUNNER_ARCH"),
        },
        "docker": {
            "client_version": client.get("Version"), "client_api": client.get("ApiVersion"),
            "server_version": (server.get("Version") or {}).get("Version") if isinstance(server.get("Version"), dict) else server.get("Version"),
            "server_api": server.get("ApiVersion"), "storage_driver": info.get("Driver"),
            "image_store_driver_type": next((row[1] for row in info.get("DriverStatus", []) if isinstance(row, list) and len(row) == 2 and row[0].lower() == "driver-type"), None),
        },
        "buildx": {"version": buildx_version, **parsed},
    }


def capture(path: Path, image_reference: str, phase: str) -> None:
    if phase not in ("before", "pre-scan", "post-scan", "after"):
        raise ValueError("capture phase is invalid")
    snapshot = _docker_snapshot(image_reference)
    evidence = {"phase": phase, "image": snapshot, "environment": _runtime_info()}
    path.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def sanitize_build_metadata(source: Path, destination: Path) -> dict:
    """Retain only build output identifiers, never the entire BuildKit metadata object."""
    raw = json.loads(source.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Buildx metadata root must be an object")
    raw_config_digest = raw.get("containerimage.config.digest")
    config_digest = _digest(raw_config_digest, "Buildx config digest") if raw_config_digest is not None else None
    image_digest = _digest(raw.get("containerimage.digest"), "Buildx output digest")
    descriptor = raw.get("containerimage.descriptor")
    if not isinstance(descriptor, dict):
        raise ValueError("Buildx output descriptor is missing")
    safe_descriptor = {
        "digest": _digest(descriptor.get("digest"), "Buildx output descriptor digest"),
        "mediaType": descriptor.get("mediaType"),
        "size": descriptor.get("size"),
    }
    annotations = descriptor.get("annotations") or {}
    if annotations:
        if not isinstance(annotations, dict):
            raise ValueError("Buildx output descriptor annotations are malformed")
        annotation_config_digest = annotations.get("config.digest")
        if annotation_config_digest is not None:
            annotation_config_digest = _digest(annotation_config_digest, "Buildx descriptor config annotation")
        if config_digest is not None and annotation_config_digest not in (None, config_digest):
            raise ValueError("Buildx descriptor config annotation disagrees with its config digest")
        if annotation_config_digest:
            safe_descriptor["annotations"] = {"config.digest": annotation_config_digest}
    result = {
        "containerimage.config.digest": config_digest,
        "containerimage.digest": image_digest,
        "containerimage.descriptor": safe_descriptor,
    }
    destination.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return result


def build_metadata_diagnostic(source: Path) -> dict:
    """Describe only allowlisted Buildx identity fields; never retain raw metadata."""
    try:
        raw = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"readable_json": False, "fields": {}}
    if not isinstance(raw, dict):
        return {"readable_json": True, "root_type": type(raw).__name__, "fields": {}}
    fields = {}
    for key in ("containerimage.config.digest", "containerimage.digest"):
        value = raw.get(key)
        fields[key] = {
            "present": key in raw,
            "type": type(value).__name__ if key in raw else "missing",
            "sha256_valid": isinstance(value, str) and bool(HEX.fullmatch(value)),
        }
        if isinstance(value, str) and HEX.fullmatch(value):
            fields[key]["value"] = value
    descriptor = raw.get("containerimage.descriptor")
    fields["containerimage.descriptor"] = {"present": "containerimage.descriptor" in raw, "type": type(descriptor).__name__ if "containerimage.descriptor" in raw else "missing"}
    if isinstance(descriptor, dict):
        for key in ("digest", "mediaType", "size"):
            value = descriptor.get(key)
            if key == "digest" and isinstance(value, str) and HEX.fullmatch(value):
                fields["containerimage.descriptor"][key] = value
            elif key == "mediaType" and value in (MANIFEST_TYPES | INDEX_TYPES):
                fields["containerimage.descriptor"][key] = value
            elif key == "size" and isinstance(value, int) and value >= 0:
                fields["containerimage.descriptor"][key] = value
        annotations = descriptor.get("annotations")
        if isinstance(annotations, dict):
            value = annotations.get("config.digest")
            if isinstance(value, str) and HEX.fullmatch(value):
                fields["containerimage.descriptor"]["config.digest"] = value
    return {"readable_json": True, "root_type": "object", "fields": fields}


def load_capture(path: Path) -> tuple[str, dict, dict]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or value.get("phase") not in ("before", "pre-scan", "post-scan", "after") or not isinstance(value.get("image"), dict) or not isinstance(value.get("environment"), dict):
        raise ValueError("captured Docker identity evidence is malformed")
    return value["phase"], value["image"], value["environment"]


def verify_loaded_image(directory: Path, architecture: str) -> dict:
    identity_path = directory / f"container-identity-{architecture}.json"
    record_path = directory / f"container-image-{architecture}.json"
    identity = json.loads(identity_path.read_text(encoding="utf-8"))
    record = json.loads(record_path.read_text(encoding="utf-8"))
    reference = f"cloudattack:qualified-{architecture}"
    expected_archive_name = f"cloudattack-image-{architecture}.tar"
    if record.get("image_archive") != expected_archive_name:
        raise ValueError("qualified image archive path is unexpected")
    archive_path = directory / expected_archive_name
    if not archive_path.is_file() or sha256_file(archive_path).removeprefix("sha256:") != record.get("image_archive_sha256"):
        raise ValueError("loaded image archive digest differs from the qualified artifact record")
    if record.get("image_identity_file") != identity_path.name or sha256_file(identity_path).removeprefix("sha256:") != record.get("image_identity_sha256"):
        raise ValueError("loaded image identity evidence differs from the qualified artifact record")
    version = record.get("release_tag", "")
    if not isinstance(version, str) or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?", version):
        raise ValueError("qualified image record has an invalid release tag")
    version = version[1:]
    revision = record.get("source_revision")
    if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("qualified image record has an invalid source revision")
    if identity.get("image_reference") != reference or identity.get("platform") != f"linux/{architecture}":
        raise ValueError("qualified image identity does not match the requested reference and platform")
    if record.get("image_reference") != reference or record.get("platform") != f"linux/{architecture}":
        raise ValueError("qualified image record does not match the requested reference and platform")
    with tarfile.open(archive_path, "r:") as image_archive:
        names = set(index_tar_members(image_archive))
    if "oci-layout" in names or "index.json" in names:
        verified_archive = inspect_oci_archive(
            archive_path, identity.get("config_digest"), version, revision, architecture, reference,
        )
    else:
        verified_archive = inspect_docker_archive(
            archive_path, reference, identity.get("config_digest"), version, revision, architecture,
        )
    recorded_archive = identity.get("archive")
    if not archive_identity_matches(recorded_archive, verified_archive):
        raise ValueError("loaded image archive does not match the independently reverified qualification evidence")
    if verified_archive.get("config_digest") != identity.get("config_digest"):
        raise ValueError("loaded image archive configuration differs from the qualified configuration")
    current = _docker_snapshot(reference)
    current_id = current.get("id")
    config_digest = identity.get("config_digest")
    output_descriptor = identity.get("output_descriptor", {})
    selected_manifest = identity.get("selected_platform_manifest")
    if current_id == config_digest:
        loaded_kind = "config"
    elif current_id == output_descriptor.get("digest"):
        loaded_kind = "descriptor"
        if (
            current.get("descriptor", {}).get("digest") != current_id
            or current.get("descriptor", {}).get("media_type") != output_descriptor.get("media_type")
            or current.get("descriptor", {}).get("size") != output_descriptor.get("size")
        ):
            raise ValueError("loaded image descriptor ID is not independently identified by Docker")
    elif isinstance(selected_manifest, dict) and current_id == selected_manifest.get("digest"):
        loaded_kind = "platform-manifest"
        if (
            current.get("descriptor", {}).get("digest") != current_id
            or current.get("descriptor", {}).get("media_type") != selected_manifest.get("media_type")
            or current.get("descriptor", {}).get("size") != selected_manifest.get("size")
        ):
            raise ValueError("loaded platform manifest ID is not independently identified by Docker")
    elif (
        verified_archive.get("archive_format") == "oci-layout"
        and current_id == verified_archive.get("platform_manifest_digest")
    ):
        archive_descriptor = {
            "digest": verified_archive.get("platform_manifest_digest"),
            "media_type": verified_archive.get("platform_manifest_media_type"),
            "size": verified_archive.get("platform_manifest_size"),
        }
        loaded_descriptor = current.get("descriptor")
        if (
            not isinstance(loaded_descriptor, dict)
            or loaded_descriptor.get("digest") != archive_descriptor["digest"]
            or loaded_descriptor.get("media_type") != archive_descriptor["media_type"]
            or not isinstance(archive_descriptor["size"], int)
            or loaded_descriptor.get("size") != archive_descriptor["size"]
        ):
            raise ValueError("loaded archive platform manifest ID lacks matching Docker descriptor evidence")
        loaded_kind = "archive-platform-manifest"
    else:
        raise ValueError(f"loaded Docker image ID {current_id!r} is not the qualified config, manifest, or index identity")
    if current.get("image_reference") != reference or reference not in current.get("repo_tags", []):
        raise ValueError("loaded image does not retain its exact qualified tag")
    if current.get("os") != "linux" or current.get("architecture") != architecture:
        raise ValueError("loaded image platform differs from the qualified platform")
    if current.get("rootfs_diff_ids") != identity.get("rootfs_diff_ids"):
        raise ValueError("loaded image RootFS DiffIDs differ from the independently verified archive")
    if current.get("labels") != identity.get("docker_inspect_after", {}).get("labels"):
        raise ValueError("loaded image labels differ from the qualified image")
    if current.get("user") != "65532:65532" or current.get("entrypoint") != ["/cloudattack"]:
        raise ValueError("loaded image runtime identity is not the qualified non-root executable")
    descriptor = output_descriptor
    loaded_descriptor = current.get("descriptor")
    if loaded_kind == "archive-platform-manifest":
        expected_descriptor = {
            "digest": verified_archive["platform_manifest_digest"],
            "media_type": verified_archive["platform_manifest_media_type"],
            "size": verified_archive["platform_manifest_size"],
        }
    else:
        expected_descriptor = selected_manifest if loaded_kind == "platform-manifest" else descriptor
    if loaded_descriptor is not None and (
        loaded_descriptor.get("digest") != expected_descriptor.get("digest")
        or loaded_descriptor.get("media_type") != expected_descriptor.get("media_type")
        or loaded_descriptor.get("size") != expected_descriptor.get("size")
    ):
        raise ValueError("loaded image descriptor differs from the qualified manifest or index descriptor")
    print(json.dumps({"platform": f"linux/{architecture}", "docker_image_id": current["id"], "id_kind": loaded_kind, "release_revision": record.get("source_revision")}, sort_keys=True))
    return current


def main() -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    cap = sub.add_parser("capture")
    cap.add_argument("--output", type=Path, required=True)
    cap.add_argument("--image-reference", required=True)
    cap.add_argument("--phase", choices=("before", "pre-scan", "post-scan", "after"), required=True)
    sanitize = sub.add_parser("sanitize-build-metadata")
    sanitize.add_argument("--input", type=Path, required=True)
    sanitize.add_argument("--output", type=Path, required=True)
    check = sub.add_parser("verify")
    check.add_argument("--build-metadata", type=Path, required=True)
    check.add_argument("--before", type=Path, required=True)
    check.add_argument("--after", type=Path, required=True)
    check.add_argument("--intermediate-snapshot", type=Path, action="append", default=[])
    check.add_argument("--runtime-identities", type=Path, required=True)
    check.add_argument("--archive", type=Path, required=True)
    check.add_argument("--image-reference", required=True)
    check.add_argument("--version", required=True)
    check.add_argument("--revision", required=True)
    check.add_argument("--architecture", choices=("amd64", "arm64"), required=True)
    check.add_argument("--output", type=Path, required=True)
    loaded = sub.add_parser("verify-loaded")
    loaded.add_argument("--directory", type=Path, required=True)
    loaded.add_argument("--architecture", choices=("amd64", "arm64"), required=True)
    args = parser.parse_args()
    diagnostics = {"status": "failed", "evidence": {}}
    try:
        if args.command == "capture":
            try:
                capture(args.output, args.image_reference, args.phase)
            except (OSError, ValueError, KeyError, subprocess.SubprocessError, json.JSONDecodeError) as error:
                diagnostic = {"status": "capture_failed", "phase": args.phase, "image_reference": args.image_reference, "error": str(error)}
                args.output.write_text(json.dumps(diagnostic, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
                raise SystemExit(f"container image identity capture failed: {error}") from None
            return
        if args.command == "sanitize-build-metadata":
            sanitize_build_metadata(args.input, args.output)
            return
        if args.command == "verify-loaded":
            verify_loaded_image(args.directory, args.architecture)
            return
        metadata = json.loads(args.build_metadata.read_text(encoding="utf-8"))
        before_phase, before, before_env = load_capture(args.before)
        after_phase, after, after_env = load_capture(args.after)
        intermediate = [load_capture(path) for path in args.intermediate_snapshot]
        captures = [(before_phase, before, before_env)] + intermediate + [(after_phase, after, after_env)]
        if [phase for phase, _, _ in captures] != ["before", "pre-scan", "post-scan", "after"]:
            raise ValueError("image identity phases are missing, duplicated, or out of order")
        diagnostics["evidence"] = {
            "buildx": {key: metadata.get(key) for key in ("containerimage.config.digest", "containerimage.digest", "containerimage.descriptor")},
            "before": before,
            "after": after,
            "intermediate": [image for _, image, _ in intermediate],
            "runner": before_env,
            "archive_sha256": sha256_file(args.archive) if args.archive.is_file() else None,
        }
        if any(environment != before_env for _, _, environment in captures):
            raise ValueError("runner or Docker/Buildx environment changed during qualification")
        config_digest = metadata.get("containerimage.config.digest")
        if config_digest is not None:
            config_digest = _digest(config_digest, "Buildx config digest")
        archive_path = args.archive
        if archive_path.stat().st_size > MAX_ARCHIVE:
            raise ValueError("saved container image exceeds the 512 MiB verification limit")
        with tarfile.open(archive_path, "r:") as archive:
            names = set(index_tar_members(archive))
        if "oci-layout" in names or "index.json" in names:
            image_archive = inspect_oci_archive(archive_path, config_digest, args.version, args.revision, args.architecture, args.image_reference)
        else:
            image_archive = inspect_docker_archive(archive_path, args.image_reference, config_digest, args.version, args.revision, args.architecture)
        if before.get("labels") != after.get("labels") or before.get("user") != after.get("user") or before.get("entrypoint") != after.get("entrypoint"):
            raise ValueError("image runtime configuration changed during qualification")
        expected_labels = {
            "org.opencontainers.image.version": args.version,
            "org.opencontainers.image.revision": args.revision,
            "org.opencontainers.image.licenses": "LicenseRef-CloudAttack-Community-1.0",
        }
        if any(before.get("labels", {}).get(key) != value for key, value in expected_labels.items()):
            raise ValueError("captured Docker image labels do not match release identity")
        if before.get("user") != "65532:65532" or before.get("entrypoint") != ["/cloudattack"]:
            raise ValueError("captured Docker image is not the expected non-root executable")
        identity = validate_image_identity(
            metadata, before, after, image_archive,
            image_reference=args.image_reference,
            architecture=args.architecture,
        )
        identity_fields = ("id", "descriptor", "repo_tags", "repo_digests", "os", "architecture", "rootfs_diff_ids", "labels", "user", "entrypoint")
        for phase, snapshot, _ in captures[1:-1]:
            if any(snapshot.get(field) != before.get(field) for field in identity_fields):
                raise ValueError(f"image identity changed during {phase} qualification phase")
        runtime_cases = json.loads(args.runtime_identities.read_text(encoding="utf-8"))
        required_cases = {"version": 0, "safe-all": 0, "report-only": 0, "new-or-changed": 1, "all-block": 1, "incomplete-block": 1, "invalid-input": 2}
        if not isinstance(runtime_cases, list) or len(runtime_cases) != len(required_cases):
            raise ValueError("runtime container identity evidence is missing or duplicated")
        observed_cases = {}
        for item in runtime_cases:
            if not isinstance(item, dict) or item.get("case") in observed_cases:
                raise ValueError("runtime container identity evidence is malformed or duplicated")
            observed_cases[item["case"]] = item
        if set(observed_cases) != set(required_cases):
            raise ValueError("runtime container identity evidence does not cover every required behavior case")
        for case, expected_status in required_cases.items():
            item = observed_cases[case]
            runtime_id = _digest(item.get("container_image_id"), f"runtime container ID for {case}")
            if item.get("exit_code") != expected_status or runtime_id not in identity["runtime_image_digests"]:
                raise ValueError(f"runtime container identity for {case} is inconsistent with the tested image or expected status")
        identity["runtime_container_identities"] = runtime_cases
        identity["runtime_identities_sha256"] = sha256_file(args.runtime_identities).removeprefix("sha256:")
        identity["phase_inspections"] = {phase: snapshot for phase, snapshot, _ in captures}
        identity["phase_environments"] = {phase: environment for phase, _, environment in captures}
        identity["runner_environment"] = before_env
        args.output.write_text(json.dumps(identity, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        print(json.dumps({"image_id": identity["docker_image_id"], "image_id_kind": identity["docker_image_id_kind"], "config_digest": identity["config_digest"], "descriptor": identity["output_descriptor"], "archive_format": image_archive["archive_format"]}, sort_keys=True))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, json.JSONDecodeError, tarfile.TarError) as error:
        diagnostics["error"] = str(error)
        if args.command == "sanitize-build-metadata":
            diagnostics["evidence"]["build_metadata"] = build_metadata_diagnostic(args.input)
        if getattr(args, "output", None):
            try:
                args.output.write_text(json.dumps(diagnostics, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
            except OSError:
                pass
        raise SystemExit(f"container image identity qualification failed: {error}") from None


if __name__ == "__main__":
    main()
