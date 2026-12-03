"""Verify embedded Go VCS, module, version, and target identity for archives."""
import argparse
import json
import re
import subprocess
import tempfile
import zipfile
import tarfile
from pathlib import Path

from release_archive import extract_executable


TARGETS = (("linux", "amd64", "tar.gz"), ("linux", "arm64", "tar.gz"), ("windows", "amd64", "zip"), ("darwin", "amd64", "tar.gz"), ("darwin", "arm64", "tar.gz"))


def validate(info: dict, version: str, revision: str, go_version: str, goos: str, goarch: str) -> None:
    if not isinstance(info, dict):
        raise ValueError("Go build information root must be an object")
    expected_main = {"Path": "cloudattack-community", "Version": f"v{version}"}
    if info.get("GoVersion") != f"go{go_version}" or info.get("Main") != expected_main:
        raise ValueError("Go toolchain or main module version is missing or inconsistent")
    raw_settings = info.get("Settings")
    if not isinstance(raw_settings, list) or any(not isinstance(item, dict) for item in raw_settings):
        raise ValueError("embedded Go build settings are missing or malformed")
    settings = {item.get("Key"): item.get("Value") for item in raw_settings}
    expected = {"GOOS": goos, "GOARCH": goarch, "vcs": "git", "vcs.revision": revision, "vcs.modified": "false"}
    if any(settings.get(key) != value for key, value in expected.items()):
        raise ValueError("embedded Go target or VCS metadata is missing, dirty, or inconsistent")
    dependencies = info.get("Deps")
    if not isinstance(dependencies, list) or any(not isinstance(item, dict) for item in dependencies):
        raise ValueError("embedded Go module dependency metadata is missing")
    observed = {(item.get("Path"), item.get("Version")) for item in dependencies}
    if observed != {("gopkg.in/yaml.v3", "v3.0.1")}:
        raise ValueError(f"embedded Go module dependency inventory is unexpected: {sorted(observed)}")


def inspect_archive(archive: Path, version: str, revision: str, go_version: str, goos: str, goarch: str, go: str = "go") -> None:
    with tempfile.TemporaryDirectory(prefix="cloudattack-build-id-") as directory:
        executable = Path(directory) / ("cloudattack.exe" if goos == "windows" else "cloudattack")
        extract_executable(archive, executable, executable.name)
        result = subprocess.run([go, "version", "-m", "-json", str(executable)], check=True, capture_output=True, text=True)
        info = json.loads(result.stdout)
        validate(info, version, revision, go_version, goos, goarch)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dist", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--go-version", required=True)
    parser.add_argument("--go", default="go")
    args = parser.parse_args()
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", args.version) or not re.fullmatch(r"[0-9a-f]{40}", args.revision):
        raise SystemExit("build identity inputs must contain a semantic release version and full lowercase revision")
    for goos, goarch, suffix in TARGETS:
        path = args.dist / f"cloudattack_{args.version}_{goos}_{goarch}.{suffix}"
        try:
            inspect_archive(path, args.version, args.revision, args.go_version, goos, goarch, args.go)
        except (OSError, ValueError, subprocess.CalledProcessError, zipfile.BadZipFile, tarfile.TarError, json.JSONDecodeError) as error:
            raise SystemExit(f"build identity verification failed for {goos}/{goarch}: {error}") from None
    print("All packaged Go executables have the expected clean build identity.")


if __name__ == "__main__":
    main()
