"""Adversarial tests for release executable extraction."""
import importlib.util
import io
import tempfile
import tarfile
import unittest
import zipfile
import stat
from pathlib import Path


SCRIPT = Path(__file__).with_name("extract-release-binary.py")
SPEC = importlib.util.spec_from_file_location("extract_release_binary", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
QUALIFY_SCRIPT = Path(__file__).with_name("qualify-release.py")
QUALIFY_SPEC = importlib.util.spec_from_file_location("qualify_release", QUALIFY_SCRIPT)
assert QUALIFY_SPEC and QUALIFY_SPEC.loader
QUALIFY_MODULE = importlib.util.module_from_spec(QUALIFY_SPEC)
QUALIFY_SPEC.loader.exec_module(QUALIFY_MODULE)


class ReleaseBinaryExtractionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="cloudattack-extract-test-")
        self.directory = Path(self.temp.name)
        self.archive = self.directory / "release.tar.gz"
        self.output = self.directory / "bin" / "cloudattack"

    def tearDown(self) -> None:
        self.temp.cleanup()

    def write_archive(self, members: list[tuple[str, bytes | None, str]]) -> None:
        with tarfile.open(self.archive, "w:gz") as package:
            for name, data, kind in members:
                item = tarfile.TarInfo(name)
                if kind == "file":
                    item.size = len(data or b"")
                    package.addfile(item, io.BytesIO(data or b""))
                elif kind == "symlink":
                    item.type = tarfile.SYMTYPE
                    item.linkname = "../outside"
                    package.addfile(item)
                elif kind == "directory":
                    item.type = tarfile.DIRTYPE
                    package.addfile(item)

    def test_extracts_only_root_executable(self) -> None:
        self.write_archive([("cloudattack", b"executable", "file"), ("README.md", b"docs", "file")])
        MODULE.extract_executable(self.archive, self.output)
        self.assertEqual(self.output.read_bytes(), b"executable")
        self.assertEqual(self.output.stat().st_mode & 0o222, 0)

    def test_rejects_parent_traversal_member(self) -> None:
        self.write_archive([("cloudattack", b"executable", "file"), ("../outside", b"x", "file")])
        with self.assertRaisesRegex(ValueError, "unsafe path"):
            MODULE.extract_executable(self.archive, self.output)

    def test_rejects_symlink_member(self) -> None:
        self.write_archive([("cloudattack", b"executable", "file"), ("linked", None, "symlink")])
        with self.assertRaisesRegex(ValueError, "link or special"):
            MODULE.extract_executable(self.archive, self.output)

    def test_rejects_missing_root_executable(self) -> None:
        self.write_archive([("nested/cloudattack", b"executable", "file")])
        with self.assertRaisesRegex(ValueError, "exactly one root"):
            MODULE.extract_executable(self.archive, self.output)

    def test_extracts_windows_executable_without_extracting_other_files(self) -> None:
        zip_path = self.directory / "release.zip"
        with zipfile.ZipFile(zip_path, "w") as package:
            package.writestr("cloudattack.exe", b"windows executable")
            package.writestr("README.md", b"docs")
        output = self.directory / "windows" / "cloudattack.exe"
        MODULE.extract_executable(zip_path, output, "cloudattack.exe")
        self.assertEqual(output.read_bytes(), b"windows executable")

    def test_rejects_zip_symlink_member(self) -> None:
        zip_path = self.directory / "release.zip"
        symlink = zipfile.ZipInfo("linked")
        symlink.external_attr = (stat.S_IFLNK | 0o777) << 16
        with zipfile.ZipFile(zip_path, "w") as package:
            package.writestr("cloudattack.exe", b"windows executable")
            package.writestr(symlink, "../outside")
        with self.assertRaisesRegex(ValueError, "link or special"):
            MODULE.extract_executable(zip_path, self.directory / "windows.exe", "cloudattack.exe")

    def test_qualifies_bundled_license_and_third_party_notice(self) -> None:
        with tarfile.open(self.archive, "w:gz") as package:
            package.add("LICENSE", arcname="LICENSE")
            package.add("THIRD_PARTY_NOTICES.md", arcname="THIRD_PARTY_NOTICES.md")
        QUALIFY_MODULE.verify_license_notices(self.archive)

    def test_rejects_modified_third_party_notice_in_archive(self) -> None:
        with tarfile.open(self.archive, "w:gz") as package:
            package.add("LICENSE", arcname="LICENSE")
            item = tarfile.TarInfo("THIRD_PARTY_NOTICES.md")
            item.size = 8
            package.addfile(item, io.BytesIO(b"modified"))
        with self.assertRaisesRegex(SystemExit, "THIRD_PARTY_NOTICES.md"):
            QUALIFY_MODULE.verify_license_notices(self.archive)


if __name__ == "__main__":
    unittest.main()
