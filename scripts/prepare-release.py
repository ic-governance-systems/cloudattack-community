#!/usr/bin/env python3
"""Prepare deterministic metadata around the GoReleaser release candidate."""
import argparse
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

from release_assets import write_checksums
from enrich_runtime_sbom import CLOUDATTACK_LICENSE, enrich


PLATFORMS = [
    ("linux", "amd64", "tar.gz"),
    ("linux", "arm64", "tar.gz"),
    ("windows", "amd64", "zip"),
    ("darwin", "amd64", "tar.gz"),
    ("darwin", "arm64", "tar.gz"),
]
DOCS = ["README.md", "LICENSE", "THIRD_PARTY_NOTICES.md", "docs/installation.md", "docs/offline-install.md", "docs/verification.md"]
RELEASE_NOTES_DIRECTORY = Path("docs/releases")
MAX_RELEASE_NOTES_BYTES = 64 * 1024


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def changelog(tag: str) -> str:
    tags = subprocess.check_output(
        ["git", "for-each-ref", "--sort=-version:refname", "--format=%(refname:short)", "refs/tags"], text=True
    ).splitlines()
    versions = [item for item in tags if re.fullmatch(r"v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", item)]
    previous = next((versions[index + 1] for index, item in enumerate(versions[:-1]) if item == tag), None)
    if previous:
        subjects = subprocess.check_output(["git", "log", "--reverse", "--format=%s", f"{previous}..{tag}"], text=True).splitlines()
        heading = f"# CloudAttack Community {tag}\n\nChanges since {previous}:\n"
    else:
        subjects = subprocess.check_output(["git", "log", "--reverse", "--format=%s", tag], text=True).splitlines()
        heading = f"# CloudAttack Community {tag}\n\nChanges in this release:\n"
    body = "\n".join(f"- {subject.strip()}" for subject in subjects if subject.strip())
    return heading + ("\n" + body if body else "\n- Initial qualified release artifacts.") + "\n"


def reviewed_release_notes(tag: str, notes_path: Path | None = None, repository_root: Path | None = None) -> str:
    """Load deterministic, version-specific notes for a stable release."""
    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise ValueError("reviewed release notes are only accepted for stable semantic-version tags")
    root = (repository_root or Path.cwd()).resolve(strict=True)
    expected_relative = RELEASE_NOTES_DIRECTORY / f"{tag}.md"
    supplied = expected_relative if notes_path is None else notes_path
    if supplied.is_absolute() or supplied != expected_relative:
        raise ValueError(f"release notes path must be exactly {expected_relative.as_posix()}")
    candidate = root / supplied
    for parent in (root / "docs", root / RELEASE_NOTES_DIRECTORY):
        if parent.is_symlink():
            raise ValueError("release notes directories must not be symlinks")
    if candidate.is_symlink() or not candidate.is_file():
        raise ValueError(f"reviewed release notes file is missing or is a symlink: {expected_relative.as_posix()}")
    resolved = candidate.resolve(strict=True)
    if resolved.parent != (root / RELEASE_NOTES_DIRECTORY).resolve(strict=True):
        raise ValueError("release notes file resolves outside the versioned notes directory")
    raw = candidate.read_bytes()
    if not raw or len(raw) > MAX_RELEASE_NOTES_BYTES:
        raise ValueError("release notes must be non-empty and no larger than 64 KiB")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ValueError("release notes must not contain a UTF-8 BOM")
    try:
        content = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("release notes must be valid UTF-8") from None
    content = content.replace("\r\n", "\n")
    if "\r" in content or "\x00" in content:
        raise ValueError("release notes contain unsupported control characters")
    lines = content.strip().splitlines()
    expected_heading = f"# CloudAttack Community {tag}"
    if not lines or lines[0] != expected_heading or len(lines) < 3:
        raise ValueError(f"release notes must start with '{expected_heading}' and contain release details")
    if any("initial qualified release artifacts" in line.casefold() for line in lines[1:]):
        raise ValueError("release notes contain the generic initial-release placeholder")
    return content.rstrip() + "\n"


def release_changelog(tag: str, notes_path: Path | None = None, repository_root: Path | None = None) -> str:
    if re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        return reviewed_release_notes(tag, notes_path, repository_root)
    if notes_path is not None:
        raise ValueError("RC release notes retain the generated changelog behavior; --release-notes is stable-only")
    return changelog(tag)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dist", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument(
        "--release-notes",
        type=Path,
        help="version-specific reviewed notes path (stable releases require docs/releases/<tag>.md)",
    )
    args = parser.parse_args()
    dist = args.dist
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", args.version) or args.tag != f"v{args.version}":
        raise SystemExit("release tag and semantic version do not agree")
    if not re.fullmatch(r"[0-9a-f]{40}", args.revision):
        raise SystemExit("release revision must be a full lowercase Git commit hash")

    try:
        notes = release_changelog(args.tag, args.release_notes)
    except (OSError, ValueError) as error:
        raise SystemExit(f"release notes validation failed: {error}") from None

    for document in DOCS:
        shutil.copy2(Path(document), dist / Path(document).name)
    (dist / "CHANGELOG.md").write_text(notes, encoding="utf-8", newline="\n")
    toolchain = subprocess.check_output(["go", "env", "GOVERSION"], text=True).strip()
    go_version = toolchain.removeprefix("go")
    runtime_components = [
        {"name": "CloudAttack Community Edition", "version": args.version, "license": CLOUDATTACK_LICENSE, "category": "runtime"},
        {"name": "Go standard library and runtime", "version": toolchain, "license": "BSD-3-Clause", "category": "runtime"},
        {"name": "gopkg.in/yaml.v3", "version": "v3.0.1", "license": "MIT AND Apache-2.0", "category": "runtime"},
    ]

    artifacts = []
    for goos, goarch, suffix in PLATFORMS:
        name = f"cloudattack_{args.version}_{goos}_{goarch}.{suffix}"
        path = dist / name
        raw_sbom = dist / f"{name}.raw.spdx.json"
        sbom = dist / f"{name}.sbom.spdx.json"
        if not path.is_file() or not raw_sbom.is_file():
            raise SystemExit(f"missing qualified release archive or SBOM for {goos}/{goarch}")
        try:
            sbom_evidence = enrich(raw_sbom, sbom, Path("LICENSE"), path, args.version, args.revision, go_version)
        except (OSError, ValueError, json.JSONDecodeError) as error:
            raise SystemExit(f"runtime SBOM qualification failed for {goos}/{goarch}: {error}") from None
        artifacts.append({
            "filename": name,
            "operating_system": goos,
            "architecture": goarch,
            "sha256": sha256(path),
            "size_bytes": path.stat().st_size,
            "license_file": "LICENSE",
            "third_party_notices_file": "THIRD_PARTY_NOTICES.md",
            "third_party_notices_sha256": sha256(Path("THIRD_PARTY_NOTICES.md")),
            "sbom_filename": sbom.name,
            "sbom_sha256": sha256(sbom),
            "raw_sbom_filename": raw_sbom.name,
            "raw_sbom_sha256": sha256(raw_sbom),
            "sbom_subject_sha256": sbom_evidence["artifact_sha256"],
            "build_revision": args.revision,
            "license_spdx_id": CLOUDATTACK_LICENSE,
        })

    compatibility = {
        "schema_version": 1,
        "engine_version": args.version,
        "source_revision": args.revision,
        "report_schema": "1.2",
        "license_spdx_id": CLOUDATTACK_LICENSE,
        "runtime_components": runtime_components,
        "sarif_version": "2.1.0",
        "repository_config_version": 1,
        "baseline_schema_version": "1.0",
        "action_contract_version": "1.1",
        "compatible_action_engine_range": f"{args.version} (exact SHA-256 pin required)",
        "cli_exit_codes": {"0": "analysis completed and gate passed", "1": "security gate blocked", "2": "invalid input, arguments, or execution error"},
        "platforms": [f"{goos}/{goarch}" for goos, goarch, _ in PLATFORMS],
    }
    (dist / "compatibility.json").write_text(json.dumps(compatibility, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    manifest = {
        "manifest_version": 1,
        "product": "CloudAttack Community Edition",
        "version": args.version,
        "source_revision": args.revision,
        "tag": args.tag,
        "license": "CloudAttack Community License 1.0",
        "license_spdx_id": CLOUDATTACK_LICENSE,
        "runtime_components": runtime_components,
        "license_file": "LICENSE",
        "third_party_notices": "THIRD_PARTY_NOTICES.md",
        "third_party_notices_sha256": sha256(Path("THIRD_PARTY_NOTICES.md")),
        "network_required_for_scanning": False,
        "account_required": False,
        "artifacts": artifacts,
        "compatibility_manifest": "compatibility.json",
        "installation_instructions": "installation.md",
        "offline_installation_instructions": "offline-install.md",
        "verification_instructions": "verification.md",
        "qualification_results": "qualification-results.json",
    }
    (dist / "release-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    write_checksums(dist)


if __name__ == "__main__":
    main()
