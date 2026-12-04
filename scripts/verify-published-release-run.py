#!/usr/bin/env python3
"""Verify that an exact successful release workflow run actually published."""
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
    if not re.fullmatch(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", tag):
        raise ValueError("published release run requires a stable semantic-version tag")
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("source revision must be a full lowercase Git commit hash")
    if any(record.get(key) != value for key, value in expected.items()):
        raise ValueError("release workflow run identity, result, tag, or source revision does not match")
    jobs = record.get("jobs")
    if not isinstance(jobs, list):
        raise ValueError("release workflow run has no job evidence")
    publish_jobs = [job for job in jobs if isinstance(job, dict) and job.get("name") == "publish"]
    if len(publish_jobs) != 1 or publish_jobs[0].get("conclusion") != "success":
        raise ValueError("the exact release workflow run has no single successful publish job")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--record", type=Path, required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--revision", required=True)
    args = parser.parse_args()
    try:
        verify(args.record, args.tag, args.revision)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise SystemExit(f"published release workflow run verification failed: {error}") from None
    print("Successful native publication workflow run verified.")


if __name__ == "__main__":
    main()
