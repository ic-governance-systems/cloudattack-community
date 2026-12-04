"""Tests for stable release-note selection and deterministic packaging input."""
import importlib.machinery
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


SCRIPT = Path(__file__).with_name("prepare-release.py")
loader = importlib.machinery.SourceFileLoader("prepare_release", str(SCRIPT))
spec = importlib.util.spec_from_loader(loader.name, loader)
prepare_release = importlib.util.module_from_spec(spec)
loader.exec_module(prepare_release)


class PrepareReleaseNotesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="cloudattack-release-notes-")
        self.root = Path(self.temp.name)
        (self.root / "docs" / "releases").mkdir(parents=True)
        self.notes = self.root / "docs" / "releases" / "v1.1.0.md"
        self.notes.write_text(
            "# CloudAttack Community v1.1.0\n\nStable release details.\n",
            encoding="utf-8",
            newline="\n",
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_same_commit_rc_to_stable_uses_reviewed_notes_not_placeholder(self) -> None:
        with patch.object(prepare_release, "changelog", side_effect=AssertionError("stable notes must not inspect commit history")):
            result = prepare_release.release_changelog("v1.1.0", repository_root=self.root)
        self.assertIn("Stable release details.", result)
        self.assertNotIn("Initial qualified release artifacts", result)

    def test_stable_notes_are_deterministic_and_lf_normalized(self) -> None:
        self.notes.write_bytes(b"# CloudAttack Community v1.1.0\r\n\r\nStable release details.\r\n")
        first = prepare_release.reviewed_release_notes("v1.1.0", repository_root=self.root)
        second = prepare_release.reviewed_release_notes("v1.1.0", repository_root=self.root)
        self.assertEqual(first, second)
        self.assertNotIn("\r", first)
        self.assertTrue(first.endswith("\n"))

    def test_rc_keeps_generated_changelog_behavior(self) -> None:
        with patch.object(prepare_release, "changelog", return_value="# generated rc notes\n") as generated:
            self.assertEqual(prepare_release.release_changelog("v1.1.0-rc.6"), "# generated rc notes\n")
        generated.assert_called_once_with("v1.1.0-rc.6")

    def test_ordinary_stable_release_uses_its_own_versioned_notes_file(self) -> None:
        ordinary = self.root / "docs" / "releases" / "v2.0.0.md"
        ordinary.write_text("# CloudAttack Community v2.0.0\n\nOrdinary stable release notes.\n", encoding="utf-8")
        result = prepare_release.release_changelog("v2.0.0", repository_root=self.root)
        self.assertIn("Ordinary stable release notes.", result)
        self.assertNotIn("Stable release details.", result)

    def test_rejects_invalid_version_path_and_missing_notes(self) -> None:
        with self.assertRaisesRegex(ValueError, "stable semantic-version"):
            prepare_release.reviewed_release_notes("v1.1.0-rc.1", repository_root=self.root)
        with self.assertRaisesRegex(ValueError, "exactly"):
            prepare_release.reviewed_release_notes("v1.1.0", Path("docs/other.md"), self.root)
        with self.assertRaisesRegex(ValueError, "missing or is a symlink"):
            prepare_release.reviewed_release_notes("v2.0.0", repository_root=self.root)

    def test_rejects_wrong_heading_placeholder_and_invalid_content(self) -> None:
        for content in (
            "# CloudAttack Community v2.0.0\n\nWrong version.\n",
            "# CloudAttack Community v1.1.0\n\n- Initial qualified release artifacts.\n",
            "# CloudAttack Community v1.1.0\rwrong\n\nDetails.\n",
        ):
            self.notes.write_bytes(content.encode("utf-8"))
            with self.assertRaises(ValueError):
                prepare_release.reviewed_release_notes("v1.1.0", repository_root=self.root)

    def test_rejects_oversize_and_symlink_notes(self) -> None:
        self.notes.write_bytes(b"x" * (prepare_release.MAX_RELEASE_NOTES_BYTES + 1))
        with self.assertRaisesRegex(ValueError, "64 KiB"):
            prepare_release.reviewed_release_notes("v1.1.0", repository_root=self.root)
        self.notes.unlink()
        target = self.root / "outside.md"
        target.write_text("# CloudAttack Community v1.1.0\n\nDetails.\n", encoding="utf-8")
        self.notes.symlink_to(target)
        with self.assertRaisesRegex(ValueError, "symlink"):
            prepare_release.reviewed_release_notes("v1.1.0", repository_root=self.root)


if __name__ == "__main__":
    unittest.main()
