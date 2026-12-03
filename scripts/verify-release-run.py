#!/usr/bin/env python3
"""Confirm candidate artifacts came from the exact successful release workflow run."""
import argparse
import json
import re
from pathlib import Path


def verify(record_path: Path, tag: str, revision: str) -> None:
    record = json.loads(record_path.read_text(encoding="utf-8"))
    expected = {
        "workflowName": "Release qualification",
        "headSha": revision,
        "event": "workflow_dispatch",
        "status": "completed",
        "conclusion": "success",
        "headBranch": tag,
    }
    if not re.fullmatch(r"v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", tag):
        raise ValueError("release run tag is not a supported semantic version")
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("source revision must be a full lowercase Git commit hash")
    if any(record.get(key) != value for key, value in expected.items()):
        raise ValueError("release workflow run identity, result, tag, or source revision does not match")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--record", type=Path, required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--revision", required=True)
    args = parser.parse_args()
    try:
        verify(args.record, args.tag, args.revision)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise SystemExit(f"release workflow run verification failed: {error}") from None
    print("Release workflow run identity and result verified.")


if __name__ == "__main__":
    main()
