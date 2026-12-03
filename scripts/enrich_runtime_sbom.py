"""Create a traceable SPDX view with reviewed runtime licence conclusions.

The scanner SBOM is preserved byte-for-byte as evidence. This enriched file
records only reviewed conclusions for the shipped application, Go runtime,
and yaml.v3 component and binds them to the archive and source revision.
"""
import argparse
import hashlib
import json
from pathlib import Path


CLOUDATTACK_LICENSE = "LicenseRef-CloudAttack-Community-1.0"
YAML_LICENSE = "MIT AND Apache-2.0"
GO_LICENSE = "BSD-3-Clause"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def enrich(raw_path: Path, output_path: Path, license_path: Path, archive_path: Path, version: str, revision: str, go_version: str, image_digest: str | None = None) -> dict:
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
    # Syft may also emit a CPE-derived package alias for the same executable.
    # The Go module metadata above and the verified binary identity establish
    # that this is the application, so carry the reviewed conclusion to that
    # alias rather than leaving a misleading UNKNOWN/NOASSERTION record.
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
    document.setdefault("annotations", []).append({
        "annotationDate": document.get("creationInfo", {}).get("created"),
        "annotationType": "OTHER",
        "annotator": "Organization: IC Governance Systems Ltd",
        "comment": (
            f"Reviewed runtime licence conclusions. Source revision: {revision}; "
            f"release version: {version}; archive SHA-256: {artifact_digest}; "
            f"container image digest: {image_digest or 'not applicable'}; "
            f"unaltered scanner SBOM SHA-256: {raw_digest}. "
            "yaml.v3 uses file-scoped MIT and Apache-2.0 terms as documented by upstream v3.0.1."
            + (" The CPE-derived cloudattack package alias was mapped to the verified application version and LicenseRef." if app_aliases else "")
        ),
    })
    output_path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return {"raw_sbom_sha256": raw_digest, "sbom_sha256": sha256(output_path), "artifact_sha256": artifact_digest}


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
    args = parser.parse_args()
    try:
        evidence = enrich(args.raw, args.output, args.license, args.archive, args.version, args.revision, args.go_version, args.image_digest)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise SystemExit(f"runtime SBOM qualification failed: {error}") from None
    print(json.dumps(evidence, sort_keys=True))


if __name__ == "__main__":
    main()
