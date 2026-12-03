"""Create a traceable SPDX view with reviewed runtime licence conclusions.

The scanner SBOM is preserved byte-for-byte as evidence. This enriched file
records only reviewed conclusions for the shipped application, Go runtime,
and yaml.v3 component and binds them to the archive and source revision.
"""
import argparse
import hashlib
import json
import re
import tarfile
from pathlib import Path
from pathlib import PurePosixPath


CLOUDATTACK_LICENSE = "LicenseRef-CloudAttack-Community-1.0"
YAML_LICENSE = "MIT AND Apache-2.0"
GO_LICENSE = "BSD-3-Clause"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _safe_tar_member(name: str) -> bool:
    path = PurePosixPath(name)
    return not path.is_absolute() and ".." not in path.parts


def inspect_saved_image(
    archive_path: Path,
    image_reference: str,
    image_digest: str,
    version: str,
    revision: str,
    architecture: str,
) -> str:
    """Validate the saved Docker image and return its /cloudattack SHA-256."""
    if architecture not in ("amd64", "arm64"):
        raise ValueError("container architecture is unsupported")
    if not image_reference or not re.fullmatch(r"sha256:[0-9a-f]{64}", image_digest):
        raise ValueError("container image reference or digest is missing")
    if archive_path.stat().st_size > 512 * 1024 * 1024:
        raise ValueError("saved container image exceeds the 512 MiB verification limit")
    try:
        with tarfile.open(archive_path, "r:") as image:
            manifest_member = image.getmember("manifest.json")
            if not manifest_member.isfile() or manifest_member.size > 1024 * 1024:
                raise ValueError("saved container image manifest is invalid or oversized")
            manifest_data = image.extractfile(manifest_member)
            if manifest_data is None:
                raise ValueError("saved container image manifest is unreadable")
            manifests = json.load(manifest_data)
            if not isinstance(manifests, list) or len(manifests) != 1 or not isinstance(manifests[0], dict):
                raise ValueError("saved container image must contain exactly one image")
            manifest = manifests[0]
            if manifest.get("RepoTags") != [image_reference]:
                raise ValueError("saved container image tag does not match the expected reference")
            config_path = manifest.get("Config")
            layers = manifest.get("Layers")
            if not isinstance(config_path, str) or not _safe_tar_member(config_path) or not config_path.startswith("blobs/sha256/"):
                raise ValueError("saved container image config path is invalid")
            if not isinstance(layers, list) or not layers or len(layers) > 32:
                raise ValueError("saved container image layer inventory is invalid")
            config_member = image.getmember(config_path)
            if not config_member.isfile() or config_member.size > 1024 * 1024:
                raise ValueError("saved container image config is invalid or oversized")
            config_stream = image.extractfile(config_member)
            if config_stream is None:
                raise ValueError("saved container image config is unreadable")
            config_bytes = config_stream.read(1024 * 1024 + 1)
            if len(config_bytes) > 1024 * 1024:
                raise ValueError("saved container image config is oversized")
            config_digest = "sha256:" + sha256_bytes(config_bytes)
            if config_digest != image_digest:
                raise ValueError("saved container image config digest does not match the recorded image ID")
            if config_path != f"blobs/sha256/{config_digest.removeprefix('sha256:')}":
                raise ValueError("saved container image config path does not match its content digest")
            config = json.loads(config_bytes)
            if not isinstance(config, dict):
                raise ValueError("saved container image config root must be an object")
            expected_labels = {
                "org.opencontainers.image.version": version,
                "org.opencontainers.image.revision": revision,
                "org.opencontainers.image.licenses": CLOUDATTACK_LICENSE,
            }
            actual_config = config.get("config") or {}
            if not isinstance(actual_config, dict):
                raise ValueError("saved container image runtime config is malformed")
            labels = actual_config.get("Labels") or {}
            if not isinstance(labels, dict):
                raise ValueError("saved container image labels are malformed")
            if config.get("os") != "linux" or config.get("architecture") != architecture:
                raise ValueError("saved container image platform does not match the expected architecture")
            if any(labels.get(key) != value for key, value in expected_labels.items()):
                raise ValueError("saved container image labels do not match release identity and licence")
            if actual_config.get("Entrypoint") != ["/cloudattack"] or actual_config.get("User") != "65532:65532":
                raise ValueError("saved container image entrypoint or non-root identity is unexpected")

            executable_hashes = []
            unpacked_payload_total = 0
            for layer_path in layers:
                if not isinstance(layer_path, str) or not _safe_tar_member(layer_path):
                    raise ValueError("saved container image layer path is invalid")
                layer_member = image.getmember(layer_path)
                if not layer_member.isfile() or layer_member.size > 512 * 1024 * 1024:
                    raise ValueError("saved container image layer is invalid or oversized")
                layer_stream = image.extractfile(layer_member)
                if layer_stream is None:
                    raise ValueError("saved container image layer is unreadable")
                with tarfile.open(fileobj=layer_stream, mode="r:*") as layer:
                    for member_index, member in enumerate(layer):
                        if member_index >= 100_000:
                            raise ValueError("saved container image layer exceeds the 100,000 entry verification limit")
                        unpacked_payload_total += member.size
                        if unpacked_payload_total > 512 * 1024 * 1024:
                            raise ValueError("saved container image layers exceed the 512 MiB expanded payload limit")
                        member_name = member.name.removeprefix("./")
                        if member_name != "cloudattack":
                            continue
                        if not member.isfile() or member.size > 128 * 1024 * 1024:
                            raise ValueError("container executable layer entry is invalid or oversized")
                        executable_stream = layer.extractfile(member)
                        if executable_stream is None:
                            raise ValueError("container executable layer entry is unreadable")
                        executable = executable_stream.read(128 * 1024 * 1024 + 1)
                        if len(executable) > 128 * 1024 * 1024:
                            raise ValueError("container executable exceeds the verification limit")
                        executable_hashes.append(sha256_bytes(executable))
            if len(executable_hashes) != 1:
                raise ValueError("saved image must contain exactly one root /cloudattack executable")
            return executable_hashes[0]
    except (tarfile.TarError, KeyError, OSError, json.JSONDecodeError) as error:
        raise ValueError(f"saved container image is malformed: {error}") from None


def verify_container_image_package(
    document: dict,
    *,
    version: str,
    image_reference: str,
    architecture: str,
    executable_sha256: str,
    verified_image_identity: dict | None = None,
) -> dict:
    """Validate Syft's container root package without treating it as the app alias."""
    if architecture not in ("amd64", "arm64") or image_reference != f"cloudattack:qualified-{architecture}":
        raise ValueError("container image reference does not match the tested architecture")
    if len(executable_sha256) != 64 or any(character not in "0123456789abcdef" for character in executable_sha256):
        raise ValueError("verified executable checksum is malformed")
    packages = document.get("packages")
    if not isinstance(packages, list) or any(not isinstance(package, dict) for package in packages):
        raise ValueError("container SBOM package inventory is malformed")
    names = [package.get("name") for package in packages]
    expected_names = ["cloudattack-community", "gopkg.in/yaml.v3", "stdlib", "cloudattack"]
    if sorted(names) != sorted(expected_names):
        raise ValueError("container SBOM contains an unexpected or duplicate package")
    application = next(package for package in packages if package.get("name") == "cloudattack-community")
    containers = [package for package in packages if package.get("name") == "cloudattack"]
    if len(containers) != 1:
        raise ValueError("container SBOM must identify exactly one image package")
    container = containers[0]
    if not isinstance(verified_image_identity, dict):
        raise ValueError("container SBOM has no verified typed image identity evidence")
    identity_descriptor = verified_image_identity.get("output_descriptor")
    identity_archive = verified_image_identity.get("archive")
    runtime_digests = verified_image_identity.get("runtime_image_digests")
    config_digest = verified_image_identity.get("config_digest")
    docker_image_id = verified_image_identity.get("docker_image_id")
    docker_image_id_kind = verified_image_identity.get("docker_image_id_kind")
    expected_platform = f"linux/{architecture}"
    runtime_digest_values_valid = isinstance(runtime_digests, list) and all(
        isinstance(item, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", item)
        for item in runtime_digests
    )
    if (
        verified_image_identity.get("image_reference") != image_reference
        or verified_image_identity.get("platform") != expected_platform
        or not isinstance(config_digest, str)
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", config_digest)
        or not isinstance(identity_descriptor, dict)
        or not isinstance(identity_descriptor.get("digest"), str)
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", identity_descriptor["digest"])
        or docker_image_id_kind not in ("config", "manifest", "index")
        or not isinstance(identity_archive, dict)
        or identity_archive.get("config_digest") != config_digest
        or identity_archive.get("os") != "linux"
        or identity_archive.get("architecture") != architecture
        or identity_archive.get("executable_sha256") != executable_sha256
        or not isinstance(docker_image_id, str)
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", docker_image_id)
        or (docker_image_id_kind == "config" and docker_image_id != config_digest)
        or (docker_image_id_kind in ("manifest", "index") and docker_image_id != identity_descriptor["digest"])
        or not runtime_digest_values_valid
        or not {config_digest, identity_descriptor["digest"], docker_image_id}.issubset(set(runtime_digests))
    ):
        raise ValueError("container SBOM image identity does not match the verified config, platform, archive, or executable")
    refs = container.get("externalRefs", [])
    raw_checksums = container.get("checksums", [])
    if not isinstance(raw_checksums, list):
        raise ValueError("scanner container package checksums are malformed")
    scanner_checksums = [
        item.get("checksumValue") for item in raw_checksums
        if isinstance(item, dict) and item.get("algorithm") == "SHA256"
    ]
    if len(scanner_checksums) != 1 or not isinstance(scanner_checksums[0], str) or len(scanner_checksums[0]) != 64 or any(character not in "0123456789abcdef" for character in scanner_checksums[0]):
        raise ValueError("scanner container package digest is missing or malformed")
    scanner_digest = scanner_checksums[0]
    scanner_image_digest = f"sha256:{scanner_digest}"
    expected_tag = image_reference.rsplit(":", 1)[1]
    expected_purl = f"pkg:oci/cloudattack@sha256%3A{scanner_digest}?arch={architecture}&tag={expected_tag}"
    if not isinstance(refs, list) or not any(
        item.get("referenceType") == "purl"
        and item.get("referenceCategory") == "PACKAGE-MANAGER"
        and item.get("referenceLocator") == expected_purl
        for item in refs if isinstance(item, dict)
    ):
        raise ValueError("scanner container package PURL does not match its digest, architecture, and qualification tag")
    if container.get("primaryPackagePurpose") != "CONTAINER" or container.get("versionInfo") != expected_tag:
        raise ValueError("scanner CloudAttack package does not identify the exact qualified image tag")
    # Syft's SPDX root checksum is a scanner-specific identity. It is not
    # necessarily an OCI index, manifest, or config digest; keep it distinct
    # and require its PURL/tag/platform to match the exact verified image
    # reference captured around SBOM generation.
    if not any(item.get("algorithm") == "SHA256" and item.get("checksumValue") == scanner_digest for item in raw_checksums if isinstance(item, dict)):
        raise ValueError("scanner container package checksum does not match its OCI PURL")
    if container.get("licenseDeclared") != "NOASSERTION" or container.get("licenseConcluded") != "NOASSERTION":
        raise ValueError("scanner container package has unexpected aggregate licence metadata")
    relations = document.get("relationships", [])
    if not isinstance(relations, list):
        raise ValueError("container SBOM relationships are malformed")
    container_id = container.get("SPDXID")
    app_id = application.get("SPDXID")
    if not container_id or not app_id or not any(
        item.get("spdxElementId") == document.get("SPDXID")
        and item.get("relatedSpdxElement") == container_id
        and item.get("relationshipType") == "DESCRIBES"
        for item in relations if isinstance(item, dict)
    ):
        raise ValueError("container SBOM does not describe the identified image package")
    runtime_ids = {package.get("SPDXID") for package in packages if package.get("name") in expected_names[:3]}
    contained_ids = {
        item.get("relatedSpdxElement") for item in relations
        if isinstance(item, dict)
        and item.get("spdxElementId") == container_id
        and item.get("relationshipType") == "CONTAINS"
    }
    if not runtime_ids.issubset(contained_ids):
        raise ValueError("container SBOM does not relate the image package to every runtime component")
    files = document.get("files", [])
    if not isinstance(files, list):
        raise ValueError("container SBOM files inventory is malformed")
    executable_files = []
    for item in files:
        if not isinstance(item, dict) or item.get("fileName") != "cloudattack":
            continue
        file_checksums = item.get("checksums", [])
        if not isinstance(file_checksums, list):
            raise ValueError("container SBOM executable checksums are malformed")
        if any(
            checksum.get("algorithm") == "SHA256" and checksum.get("checksumValue") == executable_sha256
            for checksum in file_checksums if isinstance(checksum, dict)
        ):
            executable_files.append(item)
    if len(executable_files) != 1:
        raise ValueError("container SBOM executable file checksum does not match the saved image")
    file_id = executable_files[0].get("SPDXID")
    if not file_id or not any(
        item.get("spdxElementId") == app_id
        and item.get("relatedSpdxElement") == file_id
        and item.get("relationshipType") == "OTHER"
        and "evident-by" in item.get("comment", "")
        for item in relations if isinstance(item, dict)
    ):
        raise ValueError("container SBOM does not evidence the application by the verified executable")
    if application.get("versionInfo") != f"v{version}":
        raise ValueError("container SBOM application version is unexpected")
    app_refs = application.get("externalRefs", [])
    if not isinstance(app_refs, list):
        raise ValueError("container SBOM application references are malformed")
    app_purls = [item.get("referenceLocator") for item in app_refs if isinstance(item, dict) and item.get("referenceType") == "purl"]
    if app_purls != [f"pkg:golang/cloudattack-community@v{version}"]:
        raise ValueError("container SBOM application package URL is missing or unexpected")
    creation_info = document.get("creationInfo") or {}
    if not isinstance(creation_info, dict):
        raise ValueError("container SBOM scanner provenance is malformed")
    creators = creation_info.get("creators", [])
    if not isinstance(creators, list):
        raise ValueError("container SBOM scanner provenance is malformed")
    if "Tool: syft-1.57.2" not in creators:
        raise ValueError("container SBOM scanner identity is missing or unexpected")
    return {
        "container_spdx_id": container_id,
        "application_spdx_id": app_id,
        "image_reference": image_reference,
        "config_digest": config_digest,
        "output_descriptor_digest": identity_descriptor["digest"],
        "docker_image_id": docker_image_id,
        "docker_image_id_kind": docker_image_id_kind,
        "syft_root_package_checksum": scanner_image_digest,
        "executable_sha256": executable_sha256,
    }


def enrich(raw_path: Path, output_path: Path, license_path: Path, archive_path: Path, version: str, revision: str, go_version: str, image_digest: str | None = None, image_reference: str | None = None, image_architecture: str | None = None, executable_path: Path | None = None, image_identity_path: Path | None = None) -> dict:
    raw_bytes = raw_path.read_bytes()
    document = json.loads(raw_bytes)
    if not isinstance(document, dict):
        raise ValueError("raw scanner SBOM root must be an object")
    if document.get("spdxVersion") != "SPDX-2.3" or document.get("SPDXID") != "SPDXRef-DOCUMENT":
        raise ValueError("raw scanner SBOM is not SPDX 2.3")
    packages = document.get("packages")
    if not isinstance(packages, list) or any(not isinstance(package, dict) for package in packages):
        raise ValueError("raw scanner SBOM has no package inventory")

    def exactly_one(name: str) -> dict:
        matches = [package for package in packages if package.get("name") == name]
        if len(matches) != 1:
            raise ValueError(f"expected exactly one runtime component named {name}")
        return matches[0]

    app = exactly_one("cloudattack-community")
    yaml = exactly_one("gopkg.in/yaml.v3")
    stdlib = exactly_one("stdlib")
    if app.get("versionInfo") != f"v{version}":
        raise ValueError("scanner SBOM application version is missing, dirty, or inconsistent")
    if yaml.get("versionInfo") != "v3.0.1":
        raise ValueError("scanner SBOM yaml.v3 version is unexpected")
    if stdlib.get("versionInfo") != f"go{go_version}":
        raise ValueError("scanner SBOM Go runtime version is unexpected")
    for package in (app, yaml, stdlib):
        if not package.get("SPDXID"):
            raise ValueError("runtime SBOM package has no SPDX identifier")

    app["licenseDeclared"] = CLOUDATTACK_LICENSE
    app["licenseConcluded"] = CLOUDATTACK_LICENSE
    container_evidence = None
    if any(value is not None for value in (image_digest, image_reference, image_architecture, executable_path, image_identity_path)):
        if not all(value is not None for value in (image_digest, image_reference, image_architecture, executable_path, image_identity_path)):
            raise ValueError("container identity requires config digest, reference, architecture, executable, and typed identity evidence")
        image_identity = json.loads(image_identity_path.read_text(encoding="utf-8"))
        if not isinstance(image_identity, dict) or image_identity.get("config_digest") != image_digest:
            raise ValueError("typed container identity does not match the archive config digest")
        if image_identity.get("image_reference") != image_reference or image_identity.get("platform") != f"linux/{image_architecture}":
            raise ValueError("typed container identity does not match the SBOM image reference and architecture")
        executable_sha256 = sha256(executable_path)
        image_executable_sha256 = inspect_saved_image(
            archive_path, image_reference, image_digest, version, revision, image_architecture
        )
        if image_executable_sha256 != executable_sha256:
            raise ValueError("saved image executable does not match the qualified release binary")
        container_evidence = verify_container_image_package(
            document,
            version=version,
            image_reference=image_reference,
            architecture=image_architecture,
            executable_sha256=executable_sha256,
            verified_image_identity=image_identity,
        )
        # The package named "cloudattack" is Syft's OCI image root (purpose
        # CONTAINER), not an executable alias. Keep its scanner identity
        # intact; the verified Go module is the app.
        app_aliases = []
    else:
        # For native executable SBOMs, retain the existing reviewed CPE-alias
        # mapping behavior and its strict version check.
        app_aliases = [package for package in packages if package.get("name") == "cloudattack"]
        if len(app_aliases) > 1:
            raise ValueError("scanner SBOM has duplicate CloudAttack executable aliases")
        for alias in app_aliases:
            if alias.get("versionInfo") not in (None, "UNKNOWN", f"v{version}"):
                raise ValueError("scanner SBOM CloudAttack alias has an unexpected version")
            alias["versionInfo"] = f"v{version}"
            alias["licenseDeclared"] = CLOUDATTACK_LICENSE
            alias["licenseConcluded"] = CLOUDATTACK_LICENSE
    yaml["licenseDeclared"] = YAML_LICENSE
    yaml["licenseConcluded"] = YAML_LICENSE
    stdlib["licenseDeclared"] = GO_LICENSE
    stdlib["licenseConcluded"] = GO_LICENSE
    license_text = license_path.read_text(encoding="utf-8")
    document.setdefault("hasExtractedLicensingInfos", []).append({
        "licenseId": CLOUDATTACK_LICENSE,
        "name": "CloudAttack Community License 1.0",
        "extractedText": license_text,
        "comment": "Exact text from the source revision's LICENSE file; custom licence, not an SPDX-listed standard licence.",
    })
    raw_digest = hashlib.sha256(raw_bytes).hexdigest()
    artifact_digest = sha256(archive_path)
    document["name"] = f"CloudAttack {version} runtime licence evidence at {revision}"
    document["documentNamespace"] = f"{document['documentNamespace'].rstrip('/')}/licence-reviewed-{raw_digest}"
    typed_image_evidence = (
        f"Docker image ID: {container_evidence['docker_image_id']} (type {container_evidence['docker_image_id_kind']}); "
        f"container output descriptor digest: {container_evidence['output_descriptor_digest']}; "
        if container_evidence else "Docker image ID and output descriptor: not applicable; "
    )
    document.setdefault("annotations", []).append({
        "annotationDate": document.get("creationInfo", {}).get("created"),
        "annotationType": "OTHER",
        "annotator": "Organization: IC Governance Systems Ltd",
        "comment": (
            f"Reviewed runtime licence conclusions. Source revision: {revision}; "
            f"release version: {version}; archive SHA-256: {artifact_digest}; "
            f"container image config digest: {image_digest or 'not applicable'}; "
            f"{typed_image_evidence}"
            f"Syft root-package checksum: {container_evidence['syft_root_package_checksum'] if container_evidence else 'not applicable'}; "
            f"unaltered scanner SBOM SHA-256: {raw_digest}. "
            "yaml.v3 uses file-scoped MIT and Apache-2.0 terms as documented by upstream v3.0.1."
            + (" The scanner's OCI container root package identity was retained as a Syft-specific checksum, not treated as an OCI digest; its PURL tag and architecture were checked against the captured image reference, while the saved archive config, descriptor graph, layers, runtime identity, licence labels, and executable checksum were independently verified." if container_evidence else "")
            + (" The CPE-derived cloudattack package alias was mapped to the verified application version and LicenseRef." if app_aliases and not container_evidence else "")
        ),
    })
    output_path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return {
        "raw_sbom_sha256": raw_digest,
        "sbom_sha256": sha256(output_path),
        "artifact_sha256": artifact_digest,
        "container_identity": container_evidence,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--license", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--go-version", required=True)
    parser.add_argument("--image-digest")
    parser.add_argument("--image-reference")
    parser.add_argument("--image-architecture", choices=("amd64", "arm64"))
    parser.add_argument("--executable", type=Path)
    parser.add_argument("--image-identity", type=Path)
    args = parser.parse_args()
    try:
        evidence = enrich(args.raw, args.output, args.license, args.archive, args.version, args.revision, args.go_version, args.image_digest, args.image_reference, args.image_architecture, args.executable, args.image_identity)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise SystemExit(f"runtime SBOM qualification failed: {error}") from None
    print(json.dumps(evidence, sort_keys=True))


if __name__ == "__main__":
    main()
