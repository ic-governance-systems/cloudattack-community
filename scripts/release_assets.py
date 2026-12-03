"""Helpers for the public files included in a qualified release."""

import hashlib
from pathlib import Path


INTERNAL_BUILD_FILES = frozenset({"artifacts.json", "config.yaml", "metadata.json"})
CHECKSUM_FILE = "checksums.txt"


def public_files(dist: Path) -> list[Path]:
    excluded = INTERNAL_BUILD_FILES | {CHECKSUM_FILE}
    return sorted(path for path in dist.iterdir() if path.is_file() and path.name not in excluded)


def write_checksums(dist: Path) -> None:
    lines = []
    for path in public_files(dist):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {path.name}\n")
    (dist / CHECKSUM_FILE).write_text("".join(lines), encoding="ascii", newline="\n")
