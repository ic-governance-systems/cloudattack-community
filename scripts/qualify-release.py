#!/usr/bin/env python3
"""Verify and execute one packaged artifact on its native platform runner."""
import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import tempfile
import tarfile
import zipfile
from pathlib import Path
from release_archive import extract_executable


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_archive_checksum(archive: Path, checksum_file: Path) -> None:
    checksums = {}
    for line in checksum_file.read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([^/\\]+)", line)
        if not match or match.group(2) in checksums:
            raise SystemExit("release checksum manifest is malformed or contains duplicate names")
        checksums[match.group(2)] = match.group(1)
    if checksums.get(archive.name) != sha256(archive):
        raise SystemExit(f"SHA-256 verification failed for {archive.name}")


MAX_NOTICE_SIZE = 2 * 1024 * 1024


def normalize_text_line_endings(content: bytes) -> bytes:
    normalized = content.replace(b"\r\n", b"\n")
    if b"\r" in normalized:
        raise ValueError("licence and notice files contain unsupported bare CR line endings")
    return normalized


def canonical_git_blob(revision: str, name: str) -> bytes:
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("release revision must be a full lowercase Git commit hash")
    head = subprocess.run(["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    if head != revision:
        raise ValueError("checked out source revision does not match the release revision")
    return subprocess.run(
        ["git", "cat-file", "blob", f"{revision}:{name}"], check=True, capture_output=True
    ).stdout


def verify_license_notices(archive: Path, revision: str | None = None) -> None:
    revision = revision or subprocess.run(["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    try:
        expected = {name: normalize_text_line_endings(canonical_git_blob(revision, name)) for name in ("LICENSE", "THIRD_PARTY_NOTICES.md")}
    except (OSError, subprocess.CalledProcessError, ValueError) as error:
        raise SystemExit(f"could not verify canonical licence files for {revision}: {error}") from None
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as package:
            for name, content in expected.items():
                matches = [item for item in package.infolist() if item.filename == name]
                if len(matches) != 1 or matches[0].file_size > 2 * 1024 * 1024:
                    raise SystemExit(f"release archive does not contain the expected {name}")
                item = matches[0]
                file_type = (item.external_attr >> 16) & 0o170000
                if item.is_dir() or file_type not in {0, 0o100000}:
                    raise SystemExit(f"release archive does not contain a regular {name}")
                with package.open(item) as stream:
                    archived = stream.read(MAX_NOTICE_SIZE + 1)
                if len(archived) > MAX_NOTICE_SIZE:
                    raise SystemExit(f"release archive {name} exceeds the size limit")
                try:
                    archived_content = normalize_text_line_endings(archived)
                except ValueError as error:
                    raise SystemExit(f"release archive {name} has invalid line endings: {error}") from None
                if archived_content != content:
                    raise SystemExit(f"release archive does not contain the expected {name}")
        return
    with tarfile.open(archive, "r:gz") as package:
        for name, content in expected.items():
            matches = [item for item in package.getmembers() if item.name == name]
            if len(matches) != 1 or matches[0].size > 2 * 1024 * 1024:
                raise SystemExit(f"release archive does not contain the expected {name}")
            if not matches[0].isfile():
                raise SystemExit(f"release archive does not contain a regular {name}")
            stream = package.extractfile(matches[0])
            archived = stream.read(MAX_NOTICE_SIZE + 1) if stream is not None else b""
            if stream is None or len(archived) > MAX_NOTICE_SIZE:
                raise SystemExit(f"release archive {name} is unreadable or exceeds the size limit")
            try:
                archived_content = normalize_text_line_endings(archived)
            except ValueError as error:
                raise SystemExit(f"release archive {name} has invalid line endings: {error}") from None
            if archived_content != content:
                raise SystemExit(f"release archive does not contain the expected {name}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dist", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--os", required=True)
    parser.add_argument("--arch", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    suffix = "zip" if args.os == "windows" else "tar.gz"
    archive = args.dist / f"cloudattack_{args.version}_{args.os}_{args.arch}.{suffix}"
    verify_archive_checksum(archive, args.dist / "checksums.txt")
    verify_license_notices(archive, args.revision)

    with tempfile.TemporaryDirectory(prefix="cloudattack-native-") as temp_name:
        temp = Path(temp_name)
        binary_name = "cloudattack.exe" if args.os == "windows" else "cloudattack"
        executable = temp / binary_name
        try:
            extract_executable(archive, executable, binary_name)
        except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as error:
            raise SystemExit(f"release archive executable is unsafe or missing: {error}") from None
        version = subprocess.run([str(executable), "version"], check=True, capture_output=True, text=True).stdout
        version_match = re.fullmatch(
            r"cloudattack version ([^\s()]+) \(revision ([0-9a-f]{40}), built ([^)]+)\)\s*",
            version,
        )
        if not version_match or version_match.group(1) != args.version or version_match.group(2) != args.revision:
            raise SystemExit("packaged binary version or source revision does not match the manifest")
        safe_fixture = Path("internal/input/testdata/safe-role.json").resolve()
        findings_fixture = Path("internal/input/testdata/findings.json").resolve()
        unknown_fixture = Path("internal/input/testdata/unknown-critical.json").resolve()
        invalid_fixture = Path("internal/input/testdata/malformed.json").resolve()
        common = ["--minimum-severity", "high", "--incomplete-analysis", "block", "--evaluation-time", "2026-01-01T00:00:00Z", "--scan-id", "native-qualification", "--redact-sensitive=true", "--format", "json"]

        def scan(fixture: Path, mode: str, output_format: str = "json") -> subprocess.CompletedProcess:
            return subprocess.run(
                [str(executable), "scan", "--terraform-plan", str(fixture), *common, "--format", output_format, "--mode", mode],
                check=False,
                capture_output=True,
            )

        def report(result: subprocess.CompletedProcess) -> dict:
            try:
                return json.loads(result.stdout)
            except (json.JSONDecodeError, UnicodeDecodeError):
                return {}

        safe = scan(safe_fixture, "all")
        all_mode = scan(findings_fixture, "all")
        report_only = scan(findings_fixture, "report-only")
        new_or_changed = scan(findings_fixture, "new-or-changed")
        incomplete = scan(unknown_fixture, "report-only")
        invalid = scan(invalid_fixture, "report-only")
        repeated = scan(findings_fixture, "all")
        sarif = scan(findings_fixture, "all", "sarif")
        if safe.returncode != 0 or report(safe).get("gate", {}).get("decision") != "passed":
            raise SystemExit("packaged binary did not preserve safe-input behavior")
        if all_mode.returncode != 1 or report(all_mode).get("gate", {}).get("decision") != "blocked":
            raise SystemExit("packaged binary did not block the all-mode security finding")
        if report_only.returncode != 0 or report(report_only).get("gate", {}).get("decision") != "passed" or not report(report_only).get("findings"):
            raise SystemExit("packaged binary did not retain visible findings in report-only mode")
        if new_or_changed.returncode != 1 or report(new_or_changed).get("gate", {}).get("decision") != "blocked":
            raise SystemExit("packaged binary did not block introduced risks in new-or-changed mode")
        if incomplete.returncode != 1 or report(incomplete).get("analysis", {}).get("status") != "incomplete" or report(incomplete).get("gate", {}).get("decision") != "blocked":
            raise SystemExit("packaged binary did not fail closed on incomplete analysis")
        if invalid.returncode != 2 or invalid.stdout:
            raise SystemExit("packaged binary did not preserve invalid-input exit status")
        if all_mode.stdout != repeated.stdout:
            raise SystemExit("packaged binary output is not deterministic for identical explicit evaluation context")
        try:
            sarif_report = json.loads(sarif.stdout)
            sarif_run = sarif_report["runs"][0]
            sarif_gate = sarif_run["properties"]["cloudattackGate"]
        except (json.JSONDecodeError, UnicodeDecodeError, KeyError, IndexError, TypeError):
            raise SystemExit("packaged binary did not produce a valid SARIF report") from None
        if sarif.returncode != 1 or sarif_report.get("version") != "2.1.0" or sarif_gate.get("decision") != "blocked" or not sarif_run.get("results"):
            raise SystemExit("packaged binary SARIF output did not preserve the blocked finding and gate decision")
        combined_reports = b"\n".join(result.stdout for result in (safe, all_mode, report_only, new_or_changed, incomplete))
        if any(value in combined_reports for value in (b"open-role", b"source-role", b"external-role", b"123456789012", b"999999999999")):
            raise SystemExit("packaged binary qualification report did not redact synthetic identifiers")

    result = {
        "schema_version": 1,
        "operating_system": args.os,
        "architecture": args.arch,
        "engine_version": args.version,
        "source_revision": args.revision,
        "archive": archive.name,
        "archive_sha256_verified": True,
        "execution": "native",
        "version_command": "passed",
        "safe_fixture": "passed",
        "report_only_mode": "passed",
        "new_or_changed_mode": "passed",
        "all_mode": "passed",
        "incomplete_analysis": "passed",
        "invalid_input": "passed",
        "report_privacy": "passed",
        "license_notices": "passed",
        "sarif_output": "passed",
        "deterministic_output": "passed",
        "exit_status_contract": "passed",
    }
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Native qualification passed for {args.os}/{args.arch} on {platform.system()} {platform.machine()}.")


if __name__ == "__main__":
    main()
