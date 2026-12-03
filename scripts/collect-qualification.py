#!/usr/bin/env python3
"""Assemble source-bound release qualification facts without scan reports."""
import argparse
import hashlib
import json
from pathlib import Path

from release_assets import write_checksums


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dist", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--action-evidence", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--revision", required=True)
    args = parser.parse_args()
    evidence = []
    for path in sorted(args.evidence.glob("qualification-*.json")):
        item = json.loads(path.read_text(encoding="utf-8"))
        if item.get("engine_version") != args.version or item.get("source_revision") != args.revision:
            raise SystemExit(f"qualification evidence identity mismatch in {path.name}")
        evidence.append(item)
    expected = {"linux/amd64", "linux/arm64", "windows/amd64", "darwin/amd64", "darwin/arm64"}
    actual = {f"{item['operating_system']}/{item['architecture']}" for item in evidence}
    if actual != expected or len(evidence) != len(expected):
        raise SystemExit(f"native qualification evidence incomplete: {sorted(actual)}")
    action = json.loads(args.action_evidence.read_text(encoding="utf-8"))
    action_checks = {"safe_input", "policy_block", "report_only", "baseline", "exception", "expired_exception", "incomplete_analysis", "scanner_error", "invalid_configuration", "missing_binary_rejection", "incompatible_binary_rejection"}
    if action.get("schema_version") != 1 or action.get("integration") != "github-action" or action.get("status") != "passed" or action.get("engine_version") != args.version or action.get("source_revision") != args.revision or set(action.get("checks", {})) != action_checks or any(value != "passed" for value in action.get("checks", {}).values()):
        raise SystemExit("GitHub Action qualification evidence is incomplete or does not match the release candidate")
    record = {
        "schema_version": 1,
        "engine_version": args.version,
        "source_revision": args.revision,
        "qualification": "passed",
        "evidence_scope": "synthetic fixtures, native packaged executable, GitHub Action using the staged binary, version/revision, exit status, privacy, JSON/SARIF compatibility",
        "platforms": evidence,
        "integrations": [action],
        "not_claimed": ["third-party pipeline hosting", "Windows ARM64", "live-cloud execution", "marketplace publication"],
    }
    target = args.dist / "qualification-results.json"
    target.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    manifest_path = args.dist / "release-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["qualification_results_sha256"] = hashlib.sha256(target.read_bytes()).hexdigest()
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    write_checksums(args.dist)
    print(f"Collected native qualification evidence for {len(evidence)} platforms.")


if __name__ == "__main__":
    main()
