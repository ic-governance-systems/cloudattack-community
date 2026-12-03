#!/usr/bin/env python3
"""Safely extract only the root CloudAttack executable from a release archive."""
import argparse
import tarfile
import zipfile
from pathlib import Path
from release_archive import extract_executable


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--name", default="cloudattack")
    args = parser.parse_args()
    try:
        extract_executable(args.archive, args.output, args.name)
    except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as error:
        raise SystemExit(f"release executable extraction failed: {error}") from None


if __name__ == "__main__":
    main()
