"""Tests for traceable runtime SBOM licence enrichment."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from enrich_runtime_sbom import CLOUDATTACK_LICENSE, GO_LICENSE, YAML_LICENSE, enrich


class RuntimeSbomEnrichmentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="cloudattack-sbom-test-")
        self.directory = Path(self.temp.name)
        self.raw = self.directory / "raw.spdx.json"
        self.output = self.directory / "reviewed.spdx.json"
        self.license = self.directory / "LICENSE"
        self.archive = self.directory / "archive.tar.gz"
        self.license.write_text("custom community terms\n", encoding="utf-8")
        self.archive.write_bytes(b"qualified archive")
        self.document = {
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "documentNamespace": "https://example.invalid/spdx/test",
            "creationInfo": {"created": "2026-12-03T00:00:00Z", "creators": ["Tool: syft-1.57.2"]},
            "packages": [
                {"name": "cloudattack-community", "SPDXID": "SPDXRef-App", "versionInfo": "v1.1.0-rc.4", "licenseDeclared": "NOASSERTION", "licenseConcluded": "NOASSERTION"},
                {"name": "gopkg.in/yaml.v3", "SPDXID": "SPDXRef-Yaml", "versionInfo": "v3.0.1", "licenseDeclared": "NOASSERTION", "licenseConcluded": "NOASSERTION"},
                {"name": "stdlib", "SPDXID": "SPDXRef-Stdlib", "versionInfo": "go1.26.11", "licenseDeclared": "BSD-3-Clause", "licenseConcluded": "NOASSERTION"},
            ],
        }
        self.write_raw()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def write_raw(self) -> None:
        self.raw.write_text(json.dumps(self.document, sort_keys=True) + "\n", encoding="utf-8")

    def test_preserves_raw_sbom_and_binds_reviewed_licences(self) -> None:
        original = self.raw.read_bytes()
        revision = "a" * 40
        evidence = enrich(self.raw, self.output, self.license, self.archive, "1.1.0-rc.4", revision, "1.26.11")
        reviewed = json.loads(self.output.read_text(encoding="utf-8"))
        packages = {item["name"]: item for item in reviewed["packages"]}
        self.assertEqual(self.raw.read_bytes(), original)
        self.assertEqual(evidence["raw_sbom_sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(packages["cloudattack-community"]["licenseConcluded"], CLOUDATTACK_LICENSE)
        self.assertEqual(packages["gopkg.in/yaml.v3"]["licenseDeclared"], YAML_LICENSE)
        self.assertEqual(packages["stdlib"]["licenseConcluded"], GO_LICENSE)
        reference = reviewed["hasExtractedLicensingInfos"][0]
        self.assertEqual(reference["licenseId"], CLOUDATTACK_LICENSE)
        self.assertEqual(reference["extractedText"], self.license.read_text(encoding="utf-8"))
        self.assertIn(revision, reviewed["annotations"][0]["comment"])
        self.assertIn(evidence["artifact_sha256"], reviewed["annotations"][0]["comment"])
        self.assertIn(evidence["raw_sbom_sha256"], reviewed["annotations"][0]["comment"])

    def test_rejects_dirty_build_version(self) -> None:
        self.document["packages"][0]["versionInfo"] += "+dirty"
        self.write_raw()
        with self.assertRaisesRegex(ValueError, "dirty"):
            enrich(self.raw, self.output, self.license, self.archive, "1.1.0-rc.4", "a" * 40, "1.26.11")

    def test_rejects_unexpected_runtime_dependency_version(self) -> None:
        self.document["packages"][1]["versionInfo"] = "v3.0.2"
        self.write_raw()
        with self.assertRaisesRegex(ValueError, "yaml.v3 version"):
            enrich(self.raw, self.output, self.license, self.archive, "1.1.0-rc.4", "a" * 40, "1.26.11")

    def test_maps_scanner_cpe_alias_to_verified_application(self) -> None:
        self.document["packages"].append({
            "name": "cloudattack", "SPDXID": "SPDXRef-AppAlias", "versionInfo": "UNKNOWN",
            "licenseDeclared": "NOASSERTION", "licenseConcluded": "NOASSERTION",
        })
        self.write_raw()
        enrich(self.raw, self.output, self.license, self.archive, "1.1.0-rc.4", "a" * 40, "1.26.11")
        reviewed = json.loads(self.output.read_text(encoding="utf-8"))
        alias = next(item for item in reviewed["packages"] if item["name"] == "cloudattack")
        self.assertEqual(alias["versionInfo"], "v1.1.0-rc.4")
        self.assertEqual(alias["licenseDeclared"], CLOUDATTACK_LICENSE)
        self.assertEqual(alias["licenseConcluded"], CLOUDATTACK_LICENSE)
        self.assertIn("CPE-derived cloudattack package alias", reviewed["annotations"][0]["comment"])

    def test_rejects_alias_with_unexpected_version(self) -> None:
        self.document["packages"].append({"name": "cloudattack", "SPDXID": "SPDXRef-AppAlias", "versionInfo": "v9.9.9"})
        self.write_raw()
        with self.assertRaisesRegex(ValueError, "alias has an unexpected version"):
            enrich(self.raw, self.output, self.license, self.archive, "1.1.0-rc.4", "a" * 40, "1.26.11")


if __name__ == "__main__":
    unittest.main()
