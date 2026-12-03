#!/usr/bin/env python3
"""Verify release metadata, asset hashes, platform coverage, and source identity."""
import argparse
import hashlib
import json
import re
from pathlib import Path

from release_assets import INTERNAL_BUILD_FILES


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
        if artifact.get("filename") != expected_archive or artifact.get("sbom_filename") != expected_archive + ".sbom.spdx.json" or artifact.get("build_revision") != args.revision:
            raise SystemExit(f"release archive identity or path is invalid for {os_name}/{arch}")
        if artifact.get("license_file") != "LICENSE" or artifact.get("third_party_notices_file") != notice_path.name or artifact.get("third_party_notices_sha256") != notice_digest:
            raise SystemExit(f"applicable licence or third-party notice metadata missing for {artifact['filename']}")
        archive = args.dist / artifact["filename"]
        sbom = args.dist / artifact["sbom_filename"]
        if not archive.is_file() or archive.is_symlink() or not sbom.is_file() or sbom.is_symlink():
            raise SystemExit(f"release file missing for {artifact['filename']}")
        if digest(archive) != artifact["sha256"] or sums.get(archive.name) != artifact["sha256"]:
            raise SystemExit(f"archive digest mismatch for {archive.name}")
        if digest(sbom) != artifact["sbom_sha256"] or sums.get(sbom.name) != artifact["sbom_sha256"]:
            raise SystemExit(f"SBOM digest mismatch for {sbom.name}")
        try:
            sbom_document = json.loads(sbom.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise SystemExit(f"SBOM is not valid JSON for {sbom.name}") from None
        if not isinstance(sbom_document, dict) or sbom_document.get("spdxVersion") != "SPDX-2.3" or not sbom_document.get("SPDXID"):
            raise SystemExit(f"SBOM is not a valid SPDX 2.3 document for {sbom.name}")
    for path in args.dist.iterdir():
        if path.is_file() and path.name not in INTERNAL_BUILD_FILES | {"checksums.txt"} and sums.get(path.name) != digest(path):
            raise SystemExit(f"checksum is missing or incorrect for {path.name}")
    print("Release candidate checksums and manifests are consistent.")


if __name__ == "__main__":
    main()
