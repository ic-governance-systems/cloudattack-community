#!/usr/bin/env python3
"""Verify that the saved container images and SBOMs match their qualification records."""
import argparse
import hashlib
import json
import re
from pathlib import Path

from enrich_runtime_sbom import (
    CLOUDATTACK_LICENSE,
    GO_LICENSE,
    YAML_LICENSE,
    inspect_saved_image,
    verify_container_image_package,
)


ARCHITECTURES = ("amd64", "arm64")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def verify(directory: Path, release_tag: str, revision: str) -> dict[str, dict]:
    if not re.fullmatch(r"v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", release_tag):
        raise ValueError("container release tag is not a supported semantic version")
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("source revision must be a full lowercase Git commit hash")

    verified = {}
    for architecture in ARCHITECTURES:
        record_path = directory / f"container-image-{architecture}.json"
        record = json.loads(record_path.read_text(encoding="utf-8"))
        if not isinstance(record, dict):
            raise ValueError(f"{architecture} image qualification record must be an object")
        archive_name = f"cloudattack-image-{architecture}.tar"
        sbom_name = f"image-sbom-{architecture}.spdx.json"
        raw_sbom_name = f"image-sbom-{architecture}.raw.spdx.json"
        archive = directory / archive_name
        sbom = directory / sbom_name
        raw_sbom = directory / raw_sbom_name
        expected = {
            "schema_version": 1,
            "release_tag": release_tag,
            "source_revision": revision,
            "platform": f"linux/{architecture}",
            "image_reference": f"cloudattack:qualified-{architecture}",
            "image_archive": archive_name,
            "sbom_file": sbom_name,
            "raw_sbom_file": raw_sbom_name,
            "license_spdx_id": CLOUDATTACK_LICENSE,
        }
        if any(record.get(key) != value for key, value in expected.items()):
            raise ValueError(f"{architecture} image qualification identity is inconsistent")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", record.get("image_id", "")):
            raise ValueError(f"{architecture} image ID is invalid")
        if not archive.is_file() or sha256(archive) != record.get("image_archive_sha256"):
            raise ValueError(f"{architecture} saved image digest mismatch")
        if not sbom.is_file() or sha256(sbom) != record.get("sbom_sha256"):
            raise ValueError(f"{architecture} SBOM digest mismatch")
        if not raw_sbom.is_file() or sha256(raw_sbom) != record.get("raw_sbom_sha256"):
            raise ValueError(f"{architecture} raw scanner SBOM digest mismatch")
        sbom_document = json.loads(sbom.read_text(encoding="utf-8"))
        raw_document = json.loads(raw_sbom.read_text(encoding="utf-8"))
        if not isinstance(sbom_document, dict) or not isinstance(raw_document, dict):
            raise ValueError(f"{architecture} SBOM documents must be objects")
        if not isinstance(sbom_document, dict) or sbom_document.get("spdxVersion") != "SPDX-2.3" or not sbom_document.get("SPDXID"):
            raise ValueError(f"{architecture} SBOM is not a valid SPDX JSON document")
        if not isinstance(raw_document, dict) or raw_document.get("spdxVersion") != "SPDX-2.3" or not raw_document.get("SPDXID"):
            raise ValueError(f"{architecture} raw scanner SBOM is not a valid SPDX JSON document")
        expected_version = release_tag.removeprefix("v")
        executable_sha256 = inspect_saved_image(
            archive,
            record["image_reference"],
            record["image_id"],
            expected_version,
            revision,
            architecture,
        )
        for document, description in ((raw_document, "raw scanner"), (sbom_document, "reviewed")):
            try:
                verify_container_image_package(
                    document,
                    version=expected_version,
                    image_reference=record["image_reference"],
                    architecture=architecture,
                    executable_sha256=executable_sha256,
                )
            except ValueError as error:
                raise ValueError(f"{architecture} {description} SBOM container identity is invalid: {error}") from None
        raw_container = next(item for item in raw_document["packages"] if item.get("name") == "cloudattack")
        reviewed_container = next(item for item in sbom_document["packages"] if item.get("name") == "cloudattack")
        if raw_container != reviewed_container or raw_document.get("relationships") != sbom_document.get("relationships") or raw_document.get("files") != sbom_document.get("files"):
            raise ValueError(f"{architecture} reviewed SBOM changed scanner container identity, relationships, or file evidence")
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
        if not any(
            record["source_revision"] in item.get("comment", "")
            and record["image_id"] in item.get("comment", "")
            and record["image_archive_sha256"] in item.get("comment", "")
            and record["raw_sbom_sha256"] in item.get("comment", "")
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
    args = parser.parse_args()
    try:
        images = verify(args.directory, args.tag, args.revision)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise SystemExit(f"container qualification artifact verification failed: {error}") from None
    for architecture, record in images.items():
        print(f"{architecture}={record['image_id']}")


if __name__ == "__main__":
    main()
