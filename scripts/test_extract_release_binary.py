"""Adversarial tests for release executable extraction."""
import importlib.util
import io
import tempfile
import tarfile
import unittest
import zipfile
import stat
from pathlib import Path
from unittest.mock import patch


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
        revision = QUALIFY_MODULE.subprocess.run(["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        with tarfile.open(self.archive, "w:gz") as package:
            for name in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
                content = QUALIFY_MODULE.canonical_git_blob(revision, name)
                item = tarfile.TarInfo(name)
                item.size = len(content)
                package.addfile(item, io.BytesIO(content))
        QUALIFY_MODULE.verify_license_notices(self.archive, revision)

    def test_qualifies_bundled_notices_with_windows_checkout_line_endings(self) -> None:
        zip_path = self.directory / "release.zip"
        names = ("LICENSE", "THIRD_PARTY_NOTICES.md")
        revision = QUALIFY_MODULE.subprocess.run(["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        with zipfile.ZipFile(zip_path, "w") as package:
            for name in names:
                content = QUALIFY_MODULE.canonical_git_blob(revision, name).replace(b"\r\n", b"\n")
                package.writestr(name, content)

        original_read_bytes = Path.read_bytes

        def windows_read_bytes(path: Path) -> bytes:
            content = original_read_bytes(path).replace(b"\r\n", b"\n")
            return content.replace(b"\n", b"\r\n")

        with patch.object(QUALIFY_MODULE.Path, "read_bytes", autospec=True, side_effect=windows_read_bytes):
            QUALIFY_MODULE.verify_license_notices(zip_path, revision)

    def test_rejects_modified_third_party_notice_in_archive(self) -> None:
        with tarfile.open(self.archive, "w:gz") as package:
            license_bytes = QUALIFY_MODULE.canonical_git_blob(QUALIFY_MODULE.subprocess.run(["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip(), "LICENSE")
            license_item = tarfile.TarInfo("LICENSE")
            license_item.size = len(license_bytes)
            package.addfile(license_item, io.BytesIO(license_bytes))
            item = tarfile.TarInfo("THIRD_PARTY_NOTICES.md")
            item.size = 8
            package.addfile(item, io.BytesIO(b"modified"))
        with self.assertRaisesRegex(SystemExit, "THIRD_PARTY_NOTICES.md"):
            revision = QUALIFY_MODULE.subprocess.run(["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
            QUALIFY_MODULE.verify_license_notices(self.archive, revision)

    def test_rejects_changed_license_wording(self) -> None:
        revision = QUALIFY_MODULE.subprocess.run(["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        with tarfile.open(self.archive, "w:gz") as package:
            license_bytes = QUALIFY_MODULE.canonical_git_blob(revision, "LICENSE")
            license_item = tarfile.TarInfo("LICENSE")
            license_item.size = len(license_bytes)
            package.addfile(license_item, io.BytesIO(license_bytes))
            item = tarfile.TarInfo("THIRD_PARTY_NOTICES.md")
            content = QUALIFY_MODULE.canonical_git_blob(revision, "THIRD_PARTY_NOTICES.md").replace(b"Apache", b"Altered", 1)
            item.size = len(content)
            package.addfile(item, io.BytesIO(content))
        with self.assertRaisesRegex(SystemExit, "THIRD_PARTY_NOTICES.md"):
            QUALIFY_MODULE.verify_license_notices(self.archive, revision)

    def test_rejects_missing_notice(self) -> None:
        revision = QUALIFY_MODULE.subprocess.run(["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        with tarfile.open(self.archive, "w:gz") as package:
            license_bytes = QUALIFY_MODULE.canonical_git_blob(revision, "LICENSE")
            item = tarfile.TarInfo("LICENSE")
            item.size = len(license_bytes)
            package.addfile(item, io.BytesIO(license_bytes))
        with self.assertRaisesRegex(SystemExit, "THIRD_PARTY_NOTICES.md"):
            QUALIFY_MODULE.verify_license_notices(self.archive, revision)

    def test_rejects_missing_product_license(self) -> None:
        revision = QUALIFY_MODULE.subprocess.run(["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        with tarfile.open(self.archive, "w:gz") as package:
            content = QUALIFY_MODULE.canonical_git_blob(revision, "THIRD_PARTY_NOTICES.md")
            item = tarfile.TarInfo("THIRD_PARTY_NOTICES.md")
            item.size = len(content)
            package.addfile(item, io.BytesIO(content))
        with self.assertRaisesRegex(SystemExit, "LICENSE"):
            QUALIFY_MODULE.verify_license_notices(self.archive, revision)

    def test_rejects_modified_product_license(self) -> None:
        revision = QUALIFY_MODULE.subprocess.run(["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        with tarfile.open(self.archive, "w:gz") as package:
            for name in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
                content = QUALIFY_MODULE.canonical_git_blob(revision, name)
                if name == "LICENSE":
                    content = content.replace(b"Copyright", b"Copyright altered", 1)
                item = tarfile.TarInfo(name)
                item.size = len(content)
                package.addfile(item, io.BytesIO(content))
        with self.assertRaisesRegex(SystemExit, "LICENSE"):
            QUALIFY_MODULE.verify_license_notices(self.archive, revision)

    def test_rejects_modified_copyright_attribution(self) -> None:
        revision = QUALIFY_MODULE.subprocess.run(["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        with tarfile.open(self.archive, "w:gz") as package:
            for name in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
                content = QUALIFY_MODULE.canonical_git_blob(revision, name)
                if name == "THIRD_PARTY_NOTICES.md":
                    content = content.replace(b"Copyright", b"Copyright altered", 1)
                item = tarfile.TarInfo(name)
                item.size = len(content)
                package.addfile(item, io.BytesIO(content))
        with self.assertRaisesRegex(SystemExit, "THIRD_PARTY_NOTICES.md"):
            QUALIFY_MODULE.verify_license_notices(self.archive, revision)

    def test_rejects_unexpected_whitespace(self) -> None:
        revision = QUALIFY_MODULE.subprocess.run(["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        with tarfile.open(self.archive, "w:gz") as package:
            license_bytes = QUALIFY_MODULE.canonical_git_blob(revision, "LICENSE")
            license_item = tarfile.TarInfo("LICENSE")
            license_item.size = len(license_bytes)
            package.addfile(license_item, io.BytesIO(license_bytes))
            content = QUALIFY_MODULE.canonical_git_blob(revision, "THIRD_PARTY_NOTICES.md") + b"\n"
            item = tarfile.TarInfo("THIRD_PARTY_NOTICES.md")
            item.size = len(content)
            package.addfile(item, io.BytesIO(content))
        with self.assertRaisesRegex(SystemExit, "THIRD_PARTY_NOTICES.md"):
            QUALIFY_MODULE.verify_license_notices(self.archive, revision)

    def test_rejects_bare_car_line_endings(self) -> None:
        with self.assertRaisesRegex(ValueError, "bare CR"):
            QUALIFY_MODULE.normalize_text_line_endings(b"line\rwith bare CR")

    def test_rejects_truncated_notice(self) -> None:
        revision = QUALIFY_MODULE.subprocess.run(["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        with tarfile.open(self.archive, "w:gz") as package:
            for name in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
                content = QUALIFY_MODULE.canonical_git_blob(revision, name)
                if name == "THIRD_PARTY_NOTICES.md":
                    content = content[:-1]
                item = tarfile.TarInfo(name)
                item.size = len(content)
                package.addfile(item, io.BytesIO(content))
        with self.assertRaisesRegex(SystemExit, "THIRD_PARTY_NOTICES.md"):
            QUALIFY_MODULE.verify_license_notices(self.archive, revision)

    def test_rejects_oversized_notice(self) -> None:
        revision = QUALIFY_MODULE.subprocess.run(["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        with tarfile.open(self.archive, "w:gz") as package:
            for name in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
                content = QUALIFY_MODULE.canonical_git_blob(revision, name)
                if name == "THIRD_PARTY_NOTICES.md":
                    content = b"x" * (QUALIFY_MODULE.MAX_NOTICE_SIZE + 1)
                item = tarfile.TarInfo(name)
                item.size = len(content)
                package.addfile(item, io.BytesIO(content))
        with self.assertRaisesRegex(SystemExit, "THIRD_PARTY_NOTICES.md"):
            QUALIFY_MODULE.verify_license_notices(self.archive, revision)

    def test_rejects_archive_checksum_mismatch(self) -> None:
        self.archive.write_bytes(b"archive bytes")
        checksum_file = self.directory / "checksums.txt"
        checksum_file.write_text("0" * 64 + "  release.tar.gz\n", encoding="ascii")
        with self.assertRaisesRegex(SystemExit, "SHA-256 verification failed"):
            QUALIFY_MODULE.verify_archive_checksum(self.archive, checksum_file)


if __name__ == "__main__":
    unittest.main()
