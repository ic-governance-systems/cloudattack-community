"""Tests for release executable build identity enforcement."""
import importlib.util
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("verify-build-identity.py")
SPEC = importlib.util.spec_from_file_location("verify_build_identity", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def valid_info() -> dict:
    return {
        "GoVersion": "go1.26.11",
        "Main": {"Path": "cloudattack-community", "Version": "v1.1.0-rc.4"},
        "Deps": [{"Path": "gopkg.in/yaml.v3", "Version": "v3.0.1"}],
        "Settings": [
            {"Key": "GOOS", "Value": "linux"},
            {"Key": "GOARCH", "Value": "amd64"},
            {"Key": "vcs", "Value": "git"},
            {"Key": "vcs.revision", "Value": "a" * 40},
            {"Key": "vcs.modified", "Value": "false"},
        ],
    }


class BuildIdentityTests(unittest.TestCase):
    def assert_rejected(self, info: dict) -> None:
        with self.assertRaises(ValueError):
            MODULE.validate(info, "1.1.0-rc.4", "a" * 40, "1.26.11", "linux", "amd64")

    def test_accepts_clean_expected_build(self) -> None:
        MODULE.validate(valid_info(), "1.1.0-rc.4", "a" * 40, "1.26.11", "linux", "amd64")

    def test_rejects_dirty_build(self) -> None:
        info = valid_info()
        next(item for item in info["Settings"] if item["Key"] == "vcs.modified")["Value"] = "true"
        self.assert_rejected(info)

    def test_rejects_wrong_revision(self) -> None:
        info = valid_info()
        next(item for item in info["Settings"] if item["Key"] == "vcs.revision")["Value"] = "b" * 40
        self.assert_rejected(info)

    def test_rejects_missing_vcs_metadata(self) -> None:
        info = valid_info()
        info["Settings"] = [item for item in info["Settings"] if item["Key"] != "vcs"]
        self.assert_rejected(info)

    def test_rejects_wrong_semantic_version(self) -> None:
        info = valid_info()
        info["Main"]["Version"] = "v1.1.0-rc.4+dirty"
        self.assert_rejected(info)

    def test_rejects_unexpected_dependency(self) -> None:
        info = valid_info()
        info["Deps"].append({"Path": "example.invalid/unexpected", "Version": "v1.0.0"})
        self.assert_rejected(info)

    def test_rejects_wrong_go_target(self) -> None:
        info = valid_info()
        next(item for item in info["Settings"] if item["Key"] == "GOARCH")["Value"] = "arm64"
        self.assert_rejected(info)


if __name__ == "__main__":
    unittest.main()
