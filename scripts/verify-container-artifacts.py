#!/usr/bin/env python3
"""Verify that the saved container images and SBOMs match their qualification records."""
import argparse
import hashlib
import json
import re
from pathlib import Path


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
        archive_name = f"cloudattack-image-{architecture}.tar"
        sbom_name = f"image-sbom-{architecture}.spdx.json"
        archive = directory / archive_name
        sbom = directory / sbom_name
        expected = {
            "schema_version": 1,
            "release_tag": release_tag,
            "source_revision": revision,
            "platform": f"linux/{architecture}",
            "image_reference": f"cloudattack:qualified-{architecture}",
            "image_archive": archive_name,
            "sbom_file": sbom_name,
        }
        if any(record.get(key) != value for key, value in expected.items()):
            raise ValueError(f"{architecture} image qualification identity is inconsistent")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", record.get("image_id", "")):
            raise ValueError(f"{architecture} image ID is invalid")
        if not archive.is_file() or sha256(archive) != record.get("image_archive_sha256"):
            raise ValueError(f"{architecture} saved image digest mismatch")
        if not sbom.is_file() or sha256(sbom) != record.get("sbom_sha256"):
            raise ValueError(f"{architecture} SBOM digest mismatch")
        sbom_document = json.loads(sbom.read_text(encoding="utf-8"))
        if not isinstance(sbom_document, dict) or sbom_document.get("spdxVersion") != "SPDX-2.3" or not sbom_document.get("SPDXID"):
            raise ValueError(f"{architecture} SBOM is not a valid SPDX JSON document")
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
