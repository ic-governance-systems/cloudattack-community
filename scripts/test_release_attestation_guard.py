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
LICENSE_BYTES = b"unchanged license\n"
README_BYTES = b"unchanged readme\n"


def record_for(tag: str, revision: str, run_id: str, digest: str, name: str) -> dict:
    ref = f"refs/tags/{tag}"
    return {"verificationResult": {
        "verifiedTimestamps": [{"timestamp": "verified"}],
        "signature": {"certificate": {
            "issuer": MODULE.ISSUER,
            "sourceRepositoryIdentifier": 1234,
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

    def __init__(self, candidate_attestations=None, *, release_status=404, api_status=200):
        self.candidate_attestations = candidate_attestations or {}
        self.release_status = release_status
        self.api_status = api_status
        self.run_status = {}
        self.attestation_api_confirmed = False

    def repo_identity(self):
        return 1234

    def release(self, tag):
        if tag == CURRENT_TAG:
            return MODULE.APIResult(self.release_status, None, {})
        assets = []
        for name, data in (("LICENSE", LICENSE_BYTES), ("README.md", README_BYTES)):
            assets.append({"name": name, "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
                           "state": "uploaded", "browser_download_url": "https://github.com/example/" + name})
        return MODULE.APIResult(200, {
            "tag_name": tag, "draft": False, "prerelease": False,
            "published_at": "2026-01-01T00:00:00Z", "assets": assets,
        }, {})

    def attestations(self, digest, *, access_probe=False):
        if self.api_status == 404:
            if access_probe:
                raise MODULE.GuardError("attestation API lookup failed (HTTP 404)")
            return []
        self.attestation_api_confirmed = True
        license_digest = hashlib.sha256(LICENSE_BYTES).hexdigest()
        if digest == license_digest:
            return ([{"repository_id": 1234, "bundle_url": "https://example.invalid/prior-license.bundle"}]
                    + self.candidate_attestations.get(digest, []))
        return self.candidate_attestations.get(digest, [])

    def download_bundle(self, url):
        return url.encode()

    def download_release_asset(self, url):
        if url.endswith("/LICENSE"):
            return LICENSE_BYTES
        raise AssertionError(url)

    def request(self, url):
        if "/actions/runs/" in url and "/jobs" not in url:
            run_id = url.split("/runs/", 1)[1].split("/", 1)[0]
            attempt = url.split("/attempts/", 1)[1]
            tag, rev, conclusion = self.run_status.get(run_id, (PRIOR_TAG, PRIOR_REV, "success"))
            return MODULE.APIResult(200, {
                "path": MODULE.WORKFLOW,
                "run_attempt": int(attempt),
                "head_sha": rev,
                "head_branch": tag,
                "event": "workflow_dispatch",
                "status": "completed",
                "conclusion": conclusion,
            }, {})
        if "/jobs" in url:
            run_id = url.split("/runs/", 1)[1].split("/", 1)[0]
            tag, rev, conclusion = self.run_status.get(run_id, (PRIOR_TAG, PRIOR_REV, "success"))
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
        (self.dist / "CHANGELOG.md").write_text("v1.1.1\n", encoding="utf-8")
        (self.dist / "cloudattack_v1.1.1_linux_amd64.tar.gz").write_bytes(b"new versioned binary")
        MODULE.public_files(self.dist)
        from release_assets import write_checksums
        write_checksums(self.dist)
        self.files_by_digest = {
            hashlib.sha256(path.read_bytes()).hexdigest(): path
            for path in MODULE._candidate_assets(self.dist)
        }
        self.api = FakeAPI()
        self.revisions = {PRIOR_TAG: PRIOR_REV, CURRENT_TAG: CURRENT_REV}
        self.verifier_records = {}
        control_url = "https://example.invalid/prior-license.bundle"
        self.verifier_records[control_url] = [record_for(
            PRIOR_TAG, PRIOR_REV, "101", hashlib.sha256(LICENSE_BYTES).hexdigest(), "LICENSE")]
        self.api.run_status["101"] = (PRIOR_TAG, PRIOR_REV, "success")

    def tearDown(self):
        self.temp.cleanup()

    def verifier(self, path, bundle, repository):
        self.assertEqual(repository, REPO)
        key = bundle.decode()
        return self.verifier_records[key]

    def add_attestation(self, tag, revision, run_id, path, *, conclusion="success"):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        url = f"https://example.invalid/{tag}-{path.name}.bundle"
        self.verifier_records[url] = [record_for(tag, revision, run_id, digest, path.name)]
        self.api.run_status[run_id] = (tag, revision, conclusion)
        self.api.candidate_attestations.setdefault(digest, []).append({"repository_id": 1234, "bundle_url": url})
        return digest

    def plan(self, **kwargs):
        return MODULE.plan_attestations(
            self.dist, CURRENT_TAG, CURRENT_REV, api=self.api,
            verifier=self.verifier, tag_revision=lambda tag: self.revisions[tag],
            expected_repository_id=1234, **kwargs,
        )

    def test_identical_prior_release_files_are_allowed_but_new_release_provenance_is_planned(self):
        self.add_attestation(PRIOR_TAG, PRIOR_REV, "101", self.dist / "LICENSE")
        self.add_attestation(PRIOR_TAG, PRIOR_REV, "101", self.dist / "README.md")
        with patch.object(MODULE.subprocess, "run") as run:
            run.return_value.stdout = f"{PRIOR_TAG}\n{CURRENT_TAG}\n"
            plan = self.plan()
        by_name = {Path(item["candidate_files"][0]).name: item for item in plan["subjects"]}
        self.assertEqual(by_name["LICENSE"]["existing_provenance"], "prior")
        self.assertTrue(by_name["LICENSE"]["create_current_release_attestation"])
        self.assertIn("dist/LICENSE", plan["subject_paths_to_attest"])
        self.assertNotIn("dist/config.yaml", plan["subject_paths_to_attest"])

    def test_multiple_prior_release_attestations_do_not_block_shared_asset(self):
        path = self.dist / "LICENSE"
        self.add_attestation(PRIOR_TAG, PRIOR_REV, "101", path)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        newer_tag, newer_rev = "v1.0.9", "c" * 40
        self.revisions[newer_tag] = newer_rev
        self.verifier_records["https://example.invalid/older.bundle"] = [
            record_for(newer_tag, newer_rev, "99", digest, "LICENSE")
        ]
        self.api.run_status["99"] = (newer_tag, newer_rev, "success")
        self.api.candidate_attestations[digest].append({"repository_id": 1234, "bundle_url": "https://example.invalid/older.bundle"})
        with patch.object(MODULE.subprocess, "run") as run:
            run.return_value.stdout = f"{newer_tag}\n{PRIOR_TAG}\n{CURRENT_TAG}\n"
            plan = self.plan()
        license_item = next(item for item in plan["subjects"] if "dist/LICENSE" in item["candidate_files"])
        self.assertEqual(license_item["existing_provenance"], "prior")

    def test_current_partial_publication_attestation_is_reused(self):
        path = self.dist / "LICENSE"
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        url = "https://example.invalid/current-partial.bundle"
        self.verifier_records[url] = [record_for(CURRENT_TAG, CURRENT_REV, "202", digest, "LICENSE")]
        self.api.run_status["202"] = (CURRENT_TAG, CURRENT_REV, "failure")
        self.api.candidate_attestations[digest] = [{"repository_id": 1234, "bundle_url": url}]
        with patch.object(MODULE.subprocess, "run") as run:
            run.return_value.stdout = f"{PRIOR_TAG}\n{CURRENT_TAG}\n"
            plan = self.plan()
        license_item = next(item for item in plan["subjects"] if "dist/LICENSE" in item["candidate_files"])
        self.assertEqual(license_item["existing_provenance"], "mixed")
        self.assertFalse(license_item["create_current_release_attestation"])

    def test_mixed_prior_and_current_provenance_is_not_duplicated(self):
        path = self.dist / "LICENSE"
        self.add_attestation(PRIOR_TAG, PRIOR_REV, "101", path)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        url = "https://example.invalid/current.bundle"
        self.verifier_records[url] = [record_for(CURRENT_TAG, CURRENT_REV, "202", digest, "LICENSE")]
        self.api.run_status["202"] = (CURRENT_TAG, CURRENT_REV, "success")
        self.api.candidate_attestations[digest].append({"repository_id": 1234, "bundle_url": url})
        with patch.object(MODULE.subprocess, "run") as run:
            run.return_value.stdout = f"{PRIOR_TAG}\n{CURRENT_TAG}\n"
            plan = self.plan()
        license_item = next(item for item in plan["subjects"] if "dist/LICENSE" in item["candidate_files"])
        self.assertEqual(license_item["existing_provenance"], "mixed")
        self.assertFalse(license_item["create_current_release_attestation"])

    def test_http_200_empty_attestation_collection_means_no_prior_candidate_attestation(self):
        def empty_candidate_collections(digest, access_probe=False):
            self.api.attestation_api_confirmed = True
            return ([{"repository_id": 1234, "bundle_url": "https://example.invalid/prior-license.bundle"}]
                    if digest == hashlib.sha256(LICENSE_BYTES).hexdigest() else [])
        self.api.attestations = empty_candidate_collections
        self.verifier_records["https://example.invalid/prior-license.bundle"] = [record_for(
            PRIOR_TAG, PRIOR_REV, "101", hashlib.sha256(LICENSE_BYTES).hexdigest(), "LICENSE")]
        with patch.object(MODULE.subprocess, "run") as run:
            run.return_value.stdout = f"{PRIOR_TAG}\n{CURRENT_TAG}\n"
            plan = self.plan()
        self.assertTrue(all(item["existing_provenance"] == "none" for item in plan["subjects"] if "dist/LICENSE" not in item["candidate_files"]))

    def test_no_prior_attestations_with_http_200_empty_collection_is_a_valid_first_release_state(self):
        def no_attestations(digest, access_probe=False):
            self.api.attestation_api_confirmed = True
            return []
        self.api.attestations = no_attestations
        with patch.object(MODULE.subprocess, "run") as run:
            run.return_value.stdout = f"{PRIOR_TAG}\n{CURRENT_TAG}\n"
            plan = self.plan()
        self.assertEqual(plan["attestation_api_access"], "verified-http-200-repository-api")
        self.assertTrue(all(item["existing_provenance"] == "none" for item in plan["subjects"]))

    def test_api_404_is_not_absence_without_verified_access_probe(self):
        self.api.api_status = 404
        with self.assertRaisesRegex(MODULE.GuardError, "HTTP 404"):
            with patch.object(MODULE.subprocess, "run") as run:
                run.return_value.stdout = f"{PRIOR_TAG}\n{CURRENT_TAG}\n"
                self.plan()

    def test_existing_current_release_stops_before_attestation_plan(self):
        self.api.release_status = 200
        with self.assertRaisesRegex(MODULE.GuardError, "release already exists"):
            self.plan()

    def test_api_failure_is_not_treated_as_missing_release(self):
        self.api.release_status = 403
        with self.assertRaisesRegex(MODULE.GuardError, "HTTP 403"):
            self.plan()

    def test_wrong_repository_context_fails(self):
        with self.assertRaisesRegex(MODULE.GuardError, "repository ID"):
            MODULE.plan_attestations(self.dist, CURRENT_TAG, CURRENT_REV, api=self.api,
                tag_revision=lambda tag: self.revisions[tag], expected_repository_id=5678)

    def test_attestation_api_pagination_collects_every_page(self):
        digest = "e" * 64
        path = f"/repos/{REPO}/attestations/sha256:{digest}"
        entries = [{"repository_id": 1234, "bundle_url": "https://github.com/one"}]

        class PagingAPI(MODULE.GitHubAPI):
            def __init__(self):
                super().__init__(REPO, "fake-token")
                self.calls = []

            def request(self, url, *, accept="application/vnd.github+json"):
                self.calls.append(url)
                if "page=2" in url:
                    return MODULE.APIResult(200, {"attestations": [{"repository_id": 1234, "bundle_url": "https://github.com/two"}]}, {})
                return MODULE.APIResult(200, {"attestations": entries}, {
                    "Link": f'<https://api.github.com{path}?per_page=100&page=2>; rel="next"'
                })

        api = PagingAPI()
        result = api.attestations(digest)
        self.assertEqual([item["bundle_url"] for item in result], ["https://github.com/one", "https://github.com/two"])
        self.assertEqual(len(api.calls), 2)
        self.assertTrue(api.attestation_api_confirmed)

    def test_attestation_api_rate_limit_and_unexpected_pagination_fail_closed(self):
        digest = "f" * 64

        class ErrorAPI(MODULE.GitHubAPI):
            def __init__(self, status, link=None):
                super().__init__(REPO, "fake-token")
                self.status, self.link = status, link

            def request(self, url, *, accept="application/vnd.github+json"):
                data = {"attestations": []} if self.status == 200 else None
                return MODULE.APIResult(self.status, data, {"Link": self.link} if self.link else {})

        with self.assertRaisesRegex(MODULE.GuardError, "HTTP 429"):
            ErrorAPI(429).attestations(digest)
        path = f"/repos/{REPO}/attestations/sha256:{digest}"
        unsafe = '<https://attacker.invalid' + path + '?page=2>; rel="next"'
        with self.assertRaisesRegex(MODULE.GuardError, "unexpected next-page URL"):
            ErrorAPI(200, unsafe).attestations(digest)

        class DisappearingPageAPI(MODULE.GitHubAPI):
            def __init__(self):
                super().__init__(REPO, "fake-token")
                self.calls = 0
            def request(self, url, *, accept="application/vnd.github+json"):
                self.calls += 1
                if self.calls == 1:
                    return MODULE.APIResult(200, {"attestations": []}, {
                        "Link": f'<https://api.github.com{path}?page=2>; rel="next"'
                    })
                return MODULE.APIResult(404, None, {})

        with self.assertRaisesRegex(MODULE.GuardError, "pagination page disappeared"):
            DisappearingPageAPI().attestations(digest)

    def test_repository_identity_access_check_accepts_exact_repository_endpoint(self):
        class Response:
            status = 200
            headers = {}
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return None
            def geturl(self):
                return f"https://api.github.com/repos/{REPO}"
            def read(self, limit):
                return b'{"id":1234}'

        seen = []
        def opener(request, timeout):
            seen.append(request.full_url)
            return Response()

        api = MODULE.GitHubAPI(REPO, "test-token", opener=opener)
        self.assertEqual(api.repo_identity(), 1234)
        self.assertEqual(seen, [f"https://api.github.com/repos/{REPO}"])

    def test_bad_signature_or_unexpected_signer_is_rejected(self):
        path = self.dist / "LICENSE"
        self.api.candidate_attestations[hashlib.sha256(path.read_bytes()).hexdigest()] = [
            {"repository_id": 1234, "bundle_url": "https://example.invalid/bad.bundle"}
        ]
        def invalid_verifier(path, bundle, repo):
            raise MODULE.GuardError("GitHub CLI cryptographic attestation verification failed")
        with patch.object(MODULE.subprocess, "run") as run:
            run.return_value.stdout = f"{PRIOR_TAG}\n{CURRENT_TAG}\n"
            with self.assertRaisesRegex(MODULE.GuardError, "cryptographic"):
                MODULE.plan_attestations(self.dist, CURRENT_TAG, CURRENT_REV, api=self.api,
                    verifier=invalid_verifier, tag_revision=lambda tag: self.revisions[tag])

    def test_unexpected_workflow_source_revision_and_missing_provenance_fail(self):
        path = self.dist / "LICENSE"
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        cases = []
        for mutate in (
            lambda record: record["verificationResult"]["signature"]["certificate"].update(buildConfigURI="https://github.com/attacker/workflow.yml@refs/tags/v1.1.0"),
            lambda record: record["verificationResult"]["signature"]["certificate"].update(sourceRepositoryDigest="d" * 40),
            lambda record: record["verificationResult"]["signature"]["certificate"].update(sourceRepositoryRef="refs/heads/main"),
            lambda record: record["verificationResult"]["signature"]["certificate"].update(runInvocationURI="https://github.com/attacker/repo/actions/runs/101/attempts/1"),
        ):
            rec = record_for(PRIOR_TAG, PRIOR_REV, "101", digest, "LICENSE")
            mutate(rec)
            cases.append(rec)
        for record in cases:
            with self.subTest(record=record):
                url = "https://example.invalid/mutated.bundle"
                self.verifier_records[url] = [record]
                self.api.candidate_attestations[digest] = [{"repository_id": 1234, "bundle_url": url}]
                with patch.object(MODULE.subprocess, "run") as run:
                    run.return_value.stdout = f"{PRIOR_TAG}\n{CURRENT_TAG}\n"
                    with self.assertRaises(MODULE.GuardError):
                        self.plan()

    def test_tag_source_revision_must_resolve_exactly(self):
        with self.assertRaisesRegex(MODULE.GuardError, "tag does not resolve"):
            MODULE.plan_attestations(self.dist, CURRENT_TAG, CURRENT_REV, api=self.api,
                tag_revision=lambda tag: "f" * 40)

    def test_internal_config_is_not_a_public_attestation_subject(self):
        (self.dist / "config.yaml").write_text("internal", encoding="utf-8")
        paths = [path.name for path in MODULE._candidate_assets(self.dist)]
        self.assertNotIn("config.yaml", paths)


if __name__ == "__main__":
    unittest.main()
