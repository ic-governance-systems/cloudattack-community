#!/usr/bin/env python3
"""Verify release metadata, asset hashes, platform coverage, and source identity."""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

from release_assets import INTERNAL_BUILD_FILES
from enrich_runtime_sbom import CLOUDATTACK_LICENSE, GO_LICENSE, YAML_LICENSE


EXPECTED = {"linux/amd64", "linux/arm64", "windows/amd64", "darwin/amd64", "darwin/arm64"}
REQUIRED_PUBLIC_FILES = {"README.md", "LICENSE", "THIRD_PARTY_NOTICES.md", "installation.md", "offline-install.md", "verification.md", "CHANGELOG.md"}


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dist", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--require-qualified", action="store_true")
    parser.add_argument("--verify-build-identity", action="store_true")
    args = parser.parse_args()
    manifest = json.loads((args.dist / "release-manifest.json").read_text(encoding="utf-8"))
    compatibility = json.loads((args.dist / "compatibility.json").read_text(encoding="utf-8"))
    missing_public_files = sorted(name for name in REQUIRED_PUBLIC_FILES if not (args.dist / name).is_file() or (args.dist / name).is_symlink())
    if missing_public_files:
        raise SystemExit(f"release candidate is missing required public files: {missing_public_files}")
    if manifest.get("third_party_notices") != "THIRD_PARTY_NOTICES.md" or manifest.get("qualification_results", "qualification-results.json") != "qualification-results.json":
        raise SystemExit("release manifest contains an unsupported public asset path")
    notice_path = args.dist / "THIRD_PARTY_NOTICES.md"
    notice_digest = manifest.get("third_party_notices_sha256")
    if manifest.get("license_file") != "LICENSE" or not notice_path.is_file() or digest(notice_path) != notice_digest:
        raise SystemExit("release licence or third-party notice metadata is invalid")
    if manifest["version"] != args.version or manifest["source_revision"] != args.revision:
        raise SystemExit("release manifest version or revision mismatch")
    if manifest.get("license_spdx_id") != CLOUDATTACK_LICENSE:
        raise SystemExit("release manifest does not identify the current custom Community licence")
    if compatibility["engine_version"] != args.version or compatibility["source_revision"] != args.revision:
        raise SystemExit("compatibility manifest version or revision mismatch")
    qualification_path = args.dist / manifest.get("qualification_results", "qualification-results.json")
    qualification_digest = manifest.get("qualification_results_sha256")
    if args.require_qualified and (not qualification_digest or not qualification_path.is_file()):
        raise SystemExit("release candidate has no integrated qualification evidence")
    if qualification_digest:
        if not qualification_path.is_file() or digest(qualification_path) != qualification_digest:
            raise SystemExit("qualification evidence digest mismatch")
        qualification = json.loads(qualification_path.read_text(encoding="utf-8"))
        if qualification.get("qualification") != "passed" or qualification.get("engine_version") != args.version or qualification.get("source_revision") != args.revision:
            raise SystemExit("qualification evidence identity or status is invalid")
        qualified_platforms = {
            f"{item.get('operating_system')}/{item.get('architecture')}"
            for item in qualification.get("platforms", [])
            if item.get("execution") == "native"
            and all(item.get(key) == "passed" for key in ("version_command", "safe_fixture", "report_only_mode", "new_or_changed_mode", "all_mode", "sarif_output", "incomplete_analysis", "invalid_input", "report_privacy", "license_notices", "deterministic_output", "exit_status_contract"))
        }
        if qualified_platforms != EXPECTED:
            raise SystemExit("native qualification evidence is incomplete or contains a failed check")
        integrations = qualification.get("integrations", [])
        action_checks = {"safe_input", "policy_block", "report_only", "baseline", "exception", "expired_exception", "incomplete_analysis", "scanner_error", "invalid_configuration", "missing_binary_rejection", "incompatible_binary_rejection"}
        matching_actions = [item for item in integrations if item.get("integration") == "github-action"]
        action = matching_actions[0] if len(matching_actions) == 1 else None
        if action is None or action.get("schema_version") != 1 or action.get("status") != "passed" or action.get("engine_version") != args.version or action.get("source_revision") != args.revision or set(action.get("checks", {})) != action_checks or any(value != "passed" for value in action.get("checks", {}).values()):
            raise SystemExit("GitHub Action qualification evidence is missing, incomplete, or mismatched")
    elif args.require_qualified:
        raise SystemExit("release candidate has no qualification evidence digest")
    artifacts = manifest["artifacts"]
    platforms = {f"{item['operating_system']}/{item['architecture']}" for item in artifacts}
    if platforms != EXPECTED or len(artifacts) != len(EXPECTED):
        raise SystemExit(f"release manifest platform set differs from required set: {sorted(platforms)}")
    if args.verify_build_identity:
        toolchain = subprocess.check_output(["go", "env", "GOVERSION"], text=True).strip()
        subprocess.run([
            sys.executable, str(Path(__file__).with_name("verify-build-identity.py")),
            "--dist", str(args.dist), "--version", args.version, "--revision", args.revision,
            "--go-version", toolchain.removeprefix("go"),
        ], check=True)
    sums = {}
    for line in (args.dist / "checksums.txt").read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([^/\\]+)", line)
        if not match or match.group(2) in sums:
            raise SystemExit("checksum file is malformed or contains duplicate names")
        sums[match.group(2)] = match.group(1)
    if INTERNAL_BUILD_FILES.intersection(sums):
        raise SystemExit("checksum file includes unpublished GoReleaser build metadata")
    public_files = {path.name for path in args.dist.iterdir() if path.is_file() and not path.is_symlink() and path.name not in INTERNAL_BUILD_FILES | {"checksums.txt"}}
    if public_files != set(sums):
        raise SystemExit("checksums do not exactly cover the regular public release files")
    for artifact in manifest["artifacts"]:
        os_name = artifact["operating_system"]
        arch = artifact["architecture"]
        suffix = "zip" if os_name == "windows" else "tar.gz"
        expected_archive = f"cloudattack_{args.version}_{os_name}_{arch}.{suffix}"
        if artifact.get("filename") != expected_archive or artifact.get("sbom_filename") != expected_archive + ".sbom.spdx.json" or artifact.get("raw_sbom_filename") != expected_archive + ".raw.spdx.json" or artifact.get("build_revision") != args.revision:
            raise SystemExit(f"release archive identity or path is invalid for {os_name}/{arch}")
        if artifact.get("license_file") != "LICENSE" or artifact.get("third_party_notices_file") != notice_path.name or artifact.get("third_party_notices_sha256") != notice_digest:
            raise SystemExit(f"applicable licence or third-party notice metadata missing for {artifact['filename']}")
        if artifact.get("license_spdx_id") != CLOUDATTACK_LICENSE:
            raise SystemExit(f"current Community licence identifier missing for {artifact['filename']}")
        archive = args.dist / artifact["filename"]
        sbom = args.dist / artifact["sbom_filename"]
        raw_sbom = args.dist / artifact["raw_sbom_filename"]
        if not archive.is_file() or archive.is_symlink() or not sbom.is_file() or sbom.is_symlink() or not raw_sbom.is_file() or raw_sbom.is_symlink():
            raise SystemExit(f"release file missing for {artifact['filename']}")
        if digest(archive) != artifact["sha256"] or sums.get(archive.name) != artifact["sha256"]:
            raise SystemExit(f"archive digest mismatch for {archive.name}")
        if digest(sbom) != artifact["sbom_sha256"] or sums.get(sbom.name) != artifact["sbom_sha256"]:
            raise SystemExit(f"SBOM digest mismatch for {sbom.name}")
        if digest(raw_sbom) != artifact.get("raw_sbom_sha256") or sums.get(raw_sbom.name) != artifact.get("raw_sbom_sha256"):
            raise SystemExit(f"raw scanner SBOM digest mismatch for {raw_sbom.name}")
        if artifact.get("sbom_subject_sha256") != artifact["sha256"]:
            raise SystemExit(f"SBOM subject does not match archive digest for {archive.name}")
        try:
            sbom_document = json.loads(sbom.read_text(encoding="utf-8"))
            raw_document = json.loads(raw_sbom.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise SystemExit(f"SBOM is not valid JSON for {sbom.name}") from None
        if not isinstance(sbom_document, dict) or sbom_document.get("spdxVersion") != "SPDX-2.3" or not sbom_document.get("SPDXID"):
            raise SystemExit(f"SBOM is not a valid SPDX 2.3 document for {sbom.name}")
        if not isinstance(raw_document, dict) or raw_document.get("spdxVersion") != "SPDX-2.3" or not raw_document.get("SPDXID"):
            raise SystemExit(f"raw scanner SBOM is not a valid SPDX 2.3 document for {raw_sbom.name}")
        sbom_packages = sbom_document.get("packages")
        raw_packages = raw_document.get("packages")
        if not isinstance(sbom_packages, list) or not isinstance(raw_packages, list) or any(not isinstance(item, dict) for item in sbom_packages + raw_packages):
            raise SystemExit(f"SBOM package inventory is missing or malformed for {sbom.name}")
        runtime = {item.get("name"): item for item in sbom_packages}
        expected_runtime = {
            "cloudattack-community": (f"v{args.version}", CLOUDATTACK_LICENSE),
            "gopkg.in/yaml.v3": ("v3.0.1", YAML_LICENSE),
        }
        if any(name not in runtime or runtime[name].get("versionInfo") != version or runtime[name].get("licenseDeclared") != license_id or runtime[name].get("licenseConcluded") != license_id for name, (version, license_id) in expected_runtime.items()):
            raise SystemExit(f"runtime licence metadata is missing or inconsistent for {sbom.name}")
        aliases = [item for item in sbom_packages if item.get("name") == "cloudattack"]
        if len(aliases) > 1 or any(
            item.get("versionInfo") != f"v{args.version}"
            or item.get("licenseDeclared") != CLOUDATTACK_LICENSE
            or item.get("licenseConcluded") != CLOUDATTACK_LICENSE
            for item in aliases
        ):
            raise SystemExit(f"CloudAttack SBOM alias has unknown or inconsistent licence/version metadata in {sbom.name}")
        go_packages = [item for item in sbom_packages if item.get("name") == "stdlib"]
        if len(go_packages) != 1 or go_packages[0].get("licenseDeclared") != GO_LICENSE or go_packages[0].get("licenseConcluded") != GO_LICENSE:
            raise SystemExit(f"Go runtime licence metadata is missing or inconsistent for {sbom.name}")
        for name, version in (("cloudattack-community", f"v{args.version}"), ("gopkg.in/yaml.v3", "v3.0.1")):
            raw_matches = [item for item in raw_packages if item.get("name") == name]
            if len(raw_matches) != 1 or raw_matches[0].get("versionInfo") != version or runtime[name].get("versionInfo") != version:
                raise SystemExit(f"raw and reviewed SBOM runtime identity differs for {name}")
        raw_go = [item for item in raw_packages if item.get("name") == "stdlib"]
        if len(raw_go) != 1 or raw_go[0].get("versionInfo") != go_packages[0].get("versionInfo"):
            raise SystemExit("raw and reviewed SBOM Go runtime versions differ")
        expected_components = [
            {"name": "CloudAttack Community Edition", "version": args.version, "license": CLOUDATTACK_LICENSE, "category": "runtime"},
            {"name": "Go standard library and runtime", "version": go_packages[0].get("versionInfo"), "license": GO_LICENSE, "category": "runtime"},
            {"name": "gopkg.in/yaml.v3", "version": "v3.0.1", "license": YAML_LICENSE, "category": "runtime"},
        ]
        if manifest.get("runtime_components") != expected_components or compatibility.get("runtime_components") != expected_components:
            raise SystemExit("release or compatibility manifest runtime licence inventory does not match the SBOM")
        if compatibility.get("license_spdx_id") != CLOUDATTACK_LICENSE:
            raise SystemExit("compatibility manifest does not identify the current custom Community licence")
        refs = [item for item in sbom_document.get("hasExtractedLicensingInfos", []) if item.get("licenseId") == CLOUDATTACK_LICENSE]
        if len(refs) != 1 or refs[0].get("extractedText") != (args.dist / "LICENSE").read_text(encoding="utf-8"):
            raise SystemExit(f"custom Community LicenseRef evidence is missing or inconsistent in {sbom.name}")
        annotations = sbom_document.get("annotations", [])
        if not any(args.revision in item.get("comment", "") and artifact["sha256"] in item.get("comment", "") and artifact["raw_sbom_sha256"] in item.get("comment", "") for item in annotations):
            raise SystemExit(f"enriched SBOM is not correlated to source, artifact, and raw SBOM for {sbom.name}")
    for path in args.dist.iterdir():
        if path.is_file() and path.name not in INTERNAL_BUILD_FILES | {"checksums.txt"} and sums.get(path.name) != digest(path):
            raise SystemExit(f"checksum is missing or incorrect for {path.name}")
    print("Release candidate checksums and manifests are consistent.")


if __name__ == "__main__":
    main()
