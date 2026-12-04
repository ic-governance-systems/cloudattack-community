"""Regression tests for release-aware, fail-closed attestation planning."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
import sys
from unittest.mock import patch


SCRIPT = Path(__file__).with_name("release_attestation_guard.py")
sys.path.insert(0, str(SCRIPT.parent))
SPEC = importlib.util.spec_from_file_location("release_attestation_guard", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)

REPO = MODULE.REPOSITORY
CURRENT_TAG = "v1.1.1"
CURRENT_REV = "b" * 40
PRIOR_TAG = "v1.1.0"
PRIOR_REV = "a" * 40
LICENSE_BYTES = b"unchanged license\r\n"
README_BYTES = b"unchanged readme\r\n"


def record_for(tag: str, revision: str, run_id: str, digest: str, name: str) -> dict:
    ref = f"refs/tags/{tag}"
    return {"verificationResult": {
        "verifiedTimestamps": [{"timestamp": "verified"}],
        "signature": {"certificate": {
            "issuer": MODULE.ISSUER,
            "sourceRepositoryIdentifier": "1234",
            "sourceRepositoryURI": f"https://github.com/{REPO}",
            "sourceRepositoryRef": ref,
            "sourceRepositoryDigest": revision,
            "buildConfigURI": f"https://github.com/{REPO}/{MODULE.WORKFLOW}@{ref}",
            "buildConfigDigest": revision,
            "runInvocationURI": f"https://github.com/{REPO}/actions/runs/{run_id}/attempts/1",
        }},
        "statement": {"predicateType": MODULE.PREDICATE, "subject": [
            {"name": name, "digest": {"sha256": digest}},
        ]},
    }}


class FakeAPI:
    repository = REPO

    def __init__(self):
        self.current_tag = CURRENT_TAG
        self.release_status = {}
        self.release_overrides = {}
        self.api_status = 200
        self.candidate_attestations = {}
        self.attestation_api_confirmed = False
        self.run_status = {}
        self.release_calls = []

    def repo_identity(self):
        return 1234

    def release(self, tag):
        self.release_calls.append(tag)
        if tag == self.current_tag:
            status = self.release_status.get(tag, 404)
            return MODULE.APIResult(status, None, {})
        status = self.release_status.get(tag, 200)
        if status != 200:
            return MODULE.APIResult(status, None, {})
        assets = []
        for name, data in (("LICENSE", LICENSE_BYTES), ("README.md", README_BYTES)):
            assets.append({"name": name, "digest": "sha256:" + hashlib.sha256(data).hexdigest(), "state": "uploaded"})
        data = {
            "tag_name": tag, "draft": False, "prerelease": False,
            "published_at": "2026-01-01T00:00:00Z", "assets": assets,
        }
        data.update(self.release_overrides.get(tag, {}))
        return MODULE.APIResult(200, data, {})

    def attestations(self, digest, *, access_probe=False):
        if self.api_status != 200:
            raise MODULE.GuardError(f"attestation API lookup failed (HTTP {self.api_status})")
        self.attestation_api_confirmed = True
        return list(self.candidate_attestations.get(digest, []))

    def request(self, url):
        if "/actions/runs/" in url and "/jobs" not in url:
            run_id = url.split("/runs/", 1)[1].split("/", 1)[0]
            attempt = url.split("/attempts/", 1)[1]
            tag, rev, conclusion = self.run_status.get(run_id, (PRIOR_TAG, PRIOR_REV, "success"))
            return MODULE.APIResult(200, {
                "path": MODULE.WORKFLOW, "run_attempt": int(attempt), "head_sha": rev,
                "head_branch": tag, "event": "workflow_dispatch", "status": "completed",
                "conclusion": conclusion,
            }, {})
        if "/jobs" in url:
            run_id = url.split("/runs/", 1)[1].split("/", 1)[0]
            _, _, conclusion = self.run_status.get(run_id, (PRIOR_TAG, PRIOR_REV, "success"))
            return MODULE.APIResult(200, {"jobs": [{
                "name": "publish", "conclusion": conclusion,
                "steps": [{"name": "Attest verified release assets", "conclusion": "success"}],
            }]}, {})
        raise AssertionError(url)


class ReleaseAttestationGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="cloudattack-attestation-guard-")
        self.dist = Path(self.temp.name) / "dist"
        self.dist.mkdir()
        (self.dist / "LICENSE").write_bytes(LICENSE_BYTES)
        (self.dist / "README.md").write_bytes(README_BYTES)
        (self.dist / "CHANGELOG.md").write_text("v1.1.1\r\n", encoding="utf-8")
        (self.dist / "cloudattack_v1.1.1_linux_amd64.tar.gz").write_bytes(b"new versioned binary")
        from release_assets import write_checksums
        write_checksums(self.dist)
        self.api = FakeAPI()
        self.revisions = {PRIOR_TAG: PRIOR_REV, CURRENT_TAG: CURRENT_REV, "v1.1.2": "c" * 40}
        self.records = {}
        self.tags = f"{PRIOR_TAG}\r\n{CURRENT_TAG}\r\n"

    def tearDown(self):
        self.temp.cleanup()

    def verifier(self, path, repository):
        self.assertEqual(repository, REPO)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        return self.records.get(digest, [])

    def add_attestation(self, tag, revision, run_id, path, *, conclusion="success"):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        self.records.setdefault(digest, []).append(record_for(tag, revision, run_id, digest, path.name))
        self.api.run_status[run_id] = (tag, revision, conclusion)
        self.api.candidate_attestations.setdefault(digest, []).append({"repository_id": 1234})
        return digest

    def plan(self, tag=CURRENT_TAG, revision=CURRENT_REV, **kwargs):
        self.api.current_tag = tag
        expected_repository_id = kwargs.pop("expected_repository_id", 1234)
        tag_revision = kwargs.pop("tag_revision", lambda value: self.revisions[value])
        def git_tags(*args, **_kwargs):
            result = MODULE.subprocess.CompletedProcess(args[0], 0, self.tags, "")
            return result
        with patch.object(MODULE.subprocess, "run", side_effect=git_tags):
            return MODULE.plan_attestations(
                self.dist, tag, revision, api=self.api, verifier=self.verifier,
                tag_revision=tag_revision, expected_repository_id=expected_repository_id, **kwargs,
            )

    def test_prior_shared_assets_are_re_attested_for_new_release(self):
        self.add_attestation(PRIOR_TAG, PRIOR_REV, "101", self.dist / "LICENSE")
        self.add_attestation(PRIOR_TAG, PRIOR_REV, "101", self.dist / "README.md")
        plan = self.plan()
        by_name = {Path(item["candidate_files"][0]).name: item for item in plan["subjects"]}
        self.assertEqual(by_name["LICENSE"]["existing_provenance"], "prior")
        self.assertTrue(by_name["LICENSE"]["create_current_release_attestation"])
        self.assertIn("dist/LICENSE", plan["subject_paths_to_attest"])
        self.assertNotIn("dist/config.yaml", plan["subject_paths_to_attest"])

    def test_multiple_previous_attestations_are_all_validated(self):
        path = self.dist / "LICENSE"
        self.add_attestation(PRIOR_TAG, PRIOR_REV, "101", path)
        prior2, rev2 = "v1.0.9", "d" * 40
        self.revisions[prior2] = rev2
        self.tags = f"{prior2}\r\n{PRIOR_TAG}\r\n{CURRENT_TAG}\r\n"
        self.add_attestation(prior2, rev2, "99", path)
        plan = self.plan()
        license_item = next(item for item in plan["subjects"] if "dist/LICENSE" in item["candidate_files"])
        self.assertEqual(license_item["existing_provenance"], "prior")

    def test_current_partial_and_mixed_attestations_are_reused(self):
        path = self.dist / "LICENSE"
        self.add_attestation(PRIOR_TAG, PRIOR_REV, "101", path)
        self.add_attestation(CURRENT_TAG, CURRENT_REV, "202", path, conclusion="failure")
        plan = self.plan()
        license_item = next(item for item in plan["subjects"] if "dist/LICENSE" in item["candidate_files"])
        self.assertEqual(license_item["existing_provenance"], "mixed")
        self.assertFalse(license_item["create_current_release_attestation"])

    def test_unpublished_intermediate_tag_does_not_block_prior_release_discovery(self):
        self.tags = "v1.1.0\r\nv1.1.1\r\nv1.1.2\r\n"
        self.api.current_tag = "v1.1.2"
        self.api.release_status["v1.1.1"] = 404
        plan = self.plan(tag="v1.1.2", revision="c" * 40)
        self.assertEqual(plan["tag"], "v1.1.2")
        self.assertLess(self.api.release_calls.index("v1.1.1"), self.api.release_calls.index("v1.1.0"))

    def test_draft_or_prerelease_intermediate_is_skipped(self):
        self.tags = "v1.1.0\r\nv1.1.1\r\nv1.1.2\r\n"
        self.api.current_tag = "v1.1.2"
        self.api.release_overrides["v1.1.1"] = {"draft": True, "published_at": None}
        plan = self.plan(tag="v1.1.2", revision="c" * 40)
        self.assertEqual(plan["tag"], "v1.1.2")
        self.assertLess(self.api.release_calls.index("v1.1.1"), self.api.release_calls.index("v1.1.0"))

    def test_conflicting_prior_release_asset_digest_is_rejected(self):
        bad_assets = [{"name": "LICENSE", "digest": "sha256:" + "f" * 64, "state": "uploaded"}]
        self.api.release_overrides[PRIOR_TAG] = {"assets": bad_assets}
        with self.assertRaisesRegex(MODULE.GuardError, "does not match"):
            self.plan()

    def test_http_200_empty_attestation_collection_is_valid(self):
        plan = self.plan()
        self.assertEqual(plan["attestation_api_access"], "verified-http-200-repository-api")
        self.assertTrue(all(item["existing_provenance"] == "none" for item in plan["subjects"]))

    def test_attestation_api_failure_fails_closed(self):
        self.api.api_status = 429
        with self.assertRaisesRegex(MODULE.GuardError, "HTTP 429"):
            self.plan()

    def test_existing_current_release_and_unknown_api_errors_fail_closed(self):
        self.api.release_status[CURRENT_TAG] = 200
        with self.assertRaisesRegex(MODULE.GuardError, "release already exists"):
            self.plan()
        self.api.release_status[CURRENT_TAG] = 403
        with self.assertRaisesRegex(MODULE.GuardError, "HTTP 403"):
            self.plan()

    def test_repository_id_and_tag_revision_must_match(self):
        with self.assertRaisesRegex(MODULE.GuardError, "repository ID"):
            self.plan(expected_repository_id=5678)
        with self.assertRaisesRegex(MODULE.GuardError, "tag does not resolve"):
            self.plan(tag_revision=lambda _tag: "f" * 40)

    def test_native_cli_inventory_must_match_api_inventory(self):
        path = self.dist / "README.md"
        self.api.candidate_attestations[hashlib.sha256(path.read_bytes()).hexdigest()] = [{"repository_id": 1234}]
        with self.assertRaisesRegex(MODULE.GuardError, "inventory does not match"):
            self.plan()

    def test_native_cli_verifier_uses_unfiltered_complete_json_inventory(self):
        record = {"verificationResult": {"statement": {"subject": []}}}
        with patch.object(MODULE.subprocess, "run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = json.dumps([record])
            result = MODULE._verified_result(self.dist / "LICENSE", REPO)
        command = run.call_args.args[0]
        self.assertEqual(result, [record])
        self.assertEqual(command[:3], ["gh", "attestation", "verify"])
        self.assertIn("--format", command)
        self.assertIn("json", command)
        self.assertIn("--limit", command)
        self.assertIn(str(MODULE.MAX_ATTESTATIONS), command)
        self.assertNotIn("--bundle", command)
        self.assertNotIn("--signer-workflow", command)
        self.assertNotIn("--cert-oidc-issuer", command)
        with patch.object(MODULE.subprocess, "run") as run:
            run.return_value.returncode = 1
            run.return_value.stdout = "[]"
            with self.assertRaisesRegex(MODULE.GuardError, "cryptographic"):
                MODULE._verified_result(self.dist / "LICENSE", REPO)

    def test_attestation_inventory_pagination_is_complete_and_bounded(self):
        digest = "e" * 64
        path = f"/repos/{REPO}/attestations/sha256:{digest}"
        class PagingAPI(MODULE.GitHubAPI):
            def __init__(self):
                super().__init__(REPO, "fake-token")
                self.calls = []
            def request(self, url, *, accept="application/vnd.github+json"):
                self.calls.append(url)
                if "page=2" in url:
                    return MODULE.APIResult(200, {"attestations": [{"repository_id": 1234}]}, {})
                return MODULE.APIResult(200, {"attestations": [{"repository_id": 1234}]}, {
                    "Link": f'<https://api.github.com{path}?per_page=100&page=2>; rel="next"'
                })
        api = PagingAPI()
        self.assertEqual(len(api.attestations(digest)), 2)
        self.assertEqual(len(api.calls), 2)

    def test_prior_release_api_errors_and_invalid_provenance_fail_closed(self):
        self.api.release_status[PRIOR_TAG] = 403
        with self.assertRaisesRegex(MODULE.GuardError, "HTTP 403"):
            self.plan()

        self.api.release_status.pop(PRIOR_TAG)
        path = self.dist / "LICENSE"
        digest = self.add_attestation(PRIOR_TAG, PRIOR_REV, "101", path)
        self.records[digest][0]["verificationResult"]["signature"]["certificate"]["sourceRepositoryDigest"] = "d" * 40
        with self.assertRaises(MODULE.GuardError):
            self.plan()

    def test_unexpected_signer_workflow_ref_revision_and_invalid_signature_fail(self):
        path = self.dist / "LICENSE"
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        self.add_attestation(PRIOR_TAG, PRIOR_REV, "101", path)
        record = self.records[digest][-1]
        cert = record["verificationResult"]["signature"]["certificate"]
        cert["buildConfigURI"] = "https://github.com/attacker/workflow.yml@refs/tags/v1.1.0"
        with self.assertRaises(MODULE.GuardError):
            self.plan()

        self.records[digest] = []
        with patch.object(self, "verifier", side_effect=MODULE.GuardError("GitHub CLI cryptographic attestation verification failed")):
            with self.assertRaisesRegex(MODULE.GuardError, "cryptographic"):
                self.plan()

    def test_missing_or_truncated_native_inventory_fails_closed(self):
        path = self.dist / "LICENSE"
        self.add_attestation(PRIOR_TAG, PRIOR_REV, "101", path)
        self.records[hashlib.sha256(path.read_bytes()).hexdigest()] = []
        with self.assertRaisesRegex(MODULE.GuardError, "inventory does not match"):
            self.plan()

    def test_internal_config_is_not_a_public_attestation_subject(self):
        (self.dist / "config.yaml").write_text("internal", encoding="utf-8")
        paths = [path.name for path in MODULE._candidate_assets(self.dist)]
        self.assertNotIn("config.yaml", paths)


if __name__ == "__main__":
    unittest.main()
