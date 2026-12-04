#!/usr/bin/env python3
"""Plan release-asset attestations from verified GitHub provenance.

The guard reconciles GitHub's paginated attestation inventory with the full
JSON result from ``gh attestation verify``. GitHub CLI performs bundle
retrieval and cryptographic verification, including supported storage hosts.
This script never creates attestations or publishes assets.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from release_assets import CHECKSUM_FILE, public_files


API_ROOT = "https://api.github.com"
REPOSITORY = "ic-governance-systems/cloudattack-community"
WORKFLOW = ".github/workflows/release.yml"
ISSUER = "https://token.actions.githubusercontent.com"
PREDICATE = "https://slsa.dev/provenance/v1"
SEMVER = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
GIT_SHA = re.compile(r"^[0-9a-f]{40}$")
MAX_ATTESTATIONS = 1000


class GuardError(ValueError):
    """A publication preflight could not be proven safe."""


@dataclass(frozen=True)
class APIResult:
    status: int
    data: dict[str, Any] | None
    headers: Any


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_semver(tag: str) -> tuple[int, int, int]:
    match = SEMVER.fullmatch(tag)
    if not match:
        raise GuardError("release attestation guard requires a stable semantic-version tag")
    return tuple(int(part) for part in match.groups())


def _next_link(link_header: str | None, expected_path: str) -> str | None:
    if not link_header:
        return None
    for item in link_header.split(","):
        match = re.fullmatch(r"\s*<([^>]+)>\s*;\s*rel=\"?([^\";]+)\"?\s*", item)
        if match and match.group(2) == "next":
            parsed = urllib.parse.urlsplit(match.group(1))
            if parsed.scheme != "https" or parsed.netloc != "api.github.com" or parsed.path != expected_path:
                raise GuardError("attestation API pagination returned an unexpected next-page URL")
            return match.group(1)
    if 'rel="next"' in link_header or "rel=next" in link_header:
        raise GuardError("attestation API returned a malformed next-page link")
    return None


class GitHubAPI:
    def __init__(self, repository: str, token: str, opener: Callable = urllib.request.urlopen):
        if repository != REPOSITORY or not token:
            raise GuardError("release attestation API requires the expected repository and GitHub token")
        self.repository = repository
        self.token = token
        self.opener = opener
        self.attestation_api_confirmed = False

    def request(self, url: str, *, accept: str = "application/vnd.github+json") -> APIResult:
        parsed = urllib.parse.urlsplit(url)
        repository_path = f"/repos/{self.repository}"
        if (parsed.scheme != "https" or parsed.netloc != "api.github.com"
                or (parsed.path != repository_path and not parsed.path.startswith(repository_path + "/"))):
            raise GuardError("refusing an API request outside the expected GitHub repository")
        request = urllib.request.Request(url, headers={
            "Accept": accept,
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": "2026-03-10",
        })
        try:
            response = self.opener(request, timeout=30)
        except urllib.error.HTTPError as error:
            return APIResult(error.code, None, error.headers)
        except (OSError, TimeoutError) as error:
            raise GuardError(f"GitHub API request failed ({type(error).__name__})") from None
        with response:
            status = response.status
            headers = response.headers
            final_url = urllib.parse.urlsplit(response.geturl())
            if final_url.scheme != "https" or final_url.netloc != "api.github.com":
                raise GuardError("GitHub API request redirected outside api.github.com")
            raw = response.read(8 * 1024 * 1024 + 1)
        if len(raw) > 8 * 1024 * 1024:
            raise GuardError("GitHub API response exceeded the 8 MiB limit")
        if status != 200:
            return APIResult(status, None, headers)
        try:
            data = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise GuardError("GitHub API returned malformed JSON") from None
        if not isinstance(data, dict):
            raise GuardError("GitHub API returned an unexpected response shape")
        return APIResult(status, data, headers)

    def repo_identity(self) -> int:
        result = self.request(f"{API_ROOT}/repos/{self.repository}")
        if result.status != 200 or not isinstance(result.data, dict) or not isinstance(result.data.get("id"), int):
            raise GuardError(f"GitHub repository access could not be verified (HTTP {result.status})")
        return result.data["id"]

    def release(self, tag: str) -> APIResult:
        path = f"/repos/{self.repository}/releases/tags/{urllib.parse.quote(tag, safe='')}"
        return self.request(f"{API_ROOT}{path}")

    def attestations(self, digest: str, *, access_probe: bool = False) -> list[dict[str, Any]]:
        if not SHA256.fullmatch(digest):
            raise GuardError("attestation subject digest is malformed")
        path = f"/repos/{self.repository}/attestations/sha256:{digest}"
        url = f"{API_ROOT}{path}?per_page=100"
        results: list[dict[str, Any]] = []
        visited: set[str] = set()
        while url:
            if url in visited:
                raise GuardError("attestation API pagination repeated a page")
            visited.add(url)
            response = self.request(url)
            if response.status == 404 and not access_probe and len(visited) == 1:
                return []
            if response.status == 404 and not access_probe:
                raise GuardError("attestation API pagination page disappeared (HTTP 404)")
            if response.status != 200:
                raise GuardError(f"attestation API lookup failed (HTTP {response.status})")
            self.attestation_api_confirmed = True
            entries = response.data.get("attestations") if response.data else None
            if not isinstance(entries, list):
                raise GuardError("attestation API response omitted the attestations collection")
            for entry in entries:
                if not isinstance(entry, dict):
                    raise GuardError("attestation API returned a malformed collection entry")
                results.append(entry)
                if len(results) >= MAX_ATTESTATIONS:
                    raise GuardError("attestation inventory reached the verification limit and may be truncated")
            url = _next_link(response.headers.get("Link"), path)
        return results

def _release_assets(release: dict[str, Any], label: str) -> dict[str, str]:
    assets = release.get("assets")
    if not isinstance(assets, list):
        raise GuardError(f"{label} release response omitted its asset list")
    result: dict[str, str] = {}
    for asset in assets:
        if not isinstance(asset, dict) or not isinstance(asset.get("name"), str):
            raise GuardError(f"{label} release has malformed asset metadata")
        name, digest = asset["name"], asset.get("digest")
        if name in result:
            raise GuardError(f"{label} release has duplicate asset names")
        if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise GuardError(f"{label} release asset lacks a typed SHA-256 digest: {name}")
        if asset.get("state") != "uploaded":
            raise GuardError(f"{label} release asset is not uploaded: {name}")
        result[name] = digest.removeprefix("sha256:")
    return result


def _git_tag_revision(tag: str) -> str:
    try:
        result = subprocess.run(["git", "rev-parse", f"refs/tags/{tag}^{{commit}}"], check=True, capture_output=True, text=True)
    except (OSError, subprocess.CalledProcessError):
        raise GuardError(f"source tag is unavailable locally: {tag}") from None
    revision = result.stdout.strip()
    if not GIT_SHA.fullmatch(revision):
        raise GuardError(f"source tag does not resolve to a full commit: {tag}")
    return revision


def _verified_result(path: Path, repository: str) -> list[dict[str, Any]]:
    command = [
        "gh", "attestation", "verify", str(path),
        "--repo", repository,
        "--limit", str(MAX_ATTESTATIONS),
        "--format", "json",
    ]
    try:
        result = subprocess.run(command, check=False, capture_output=True, text=True)
    except OSError as error:
        raise GuardError(f"GitHub attestation verification tool is unavailable ({type(error).__name__})") from None
    if result.returncode != 0:
        raise GuardError("GitHub CLI cryptographic attestation verification failed")
    try:
        decoded = json.loads(result.stdout)
    except json.JSONDecodeError:
        raise GuardError("GitHub CLI returned malformed verified-attestation JSON") from None
    if not isinstance(decoded, list) or len(decoded) >= MAX_ATTESTATIONS or any(not isinstance(item, dict) for item in decoded):
        raise GuardError("GitHub CLI verified-attestation inventory is malformed or may be truncated")
    return decoded


def _parse_run_url(value: Any, repository: str) -> tuple[str, str]:
    prefix = f"https://github.com/{repository}/actions/runs/"
    if not isinstance(value, str) or not value.startswith(prefix):
        raise GuardError("attestation has an unexpected signed workflow run identity")
    match = re.fullmatch(re.escape(prefix) + r"([0-9]{1,20})/attempts/([1-9][0-9]*)", value)
    if not match:
        raise GuardError("attestation workflow invocation URI is malformed")
    return match.group(1), match.group(2)


def _check_run(api: GitHubAPI, run_id: str, attempt: str, tag: str, revision: str, *, current: bool) -> None:
    base = f"/repos/{api.repository}/actions/runs/{run_id}/attempts/{attempt}"
    run_response = api.request(f"{API_ROOT}{base}")
    if run_response.status != 200 or run_response.data is None:
        raise GuardError(f"attestation source workflow run is unavailable (HTTP {run_response.status})")
    run = run_response.data
    path = run.get("path", "").split("@", 1)[0]
    if (path != WORKFLOW or str(run.get("run_attempt")) != attempt
            or run.get("head_sha") != revision or run.get("head_branch") != tag
            or run.get("event") != "workflow_dispatch" or run.get("status") != "completed"):
        raise GuardError("attestation source run does not match the signed release workflow, tag, revision, and event")
    jobs_url = f"{API_ROOT}{base}/jobs?per_page=100"
    jobs: list[dict[str, Any]] = []
    while jobs_url:
        response = api.request(jobs_url)
        if response.status != 200 or response.data is None or not isinstance(response.data.get("jobs"), list):
            raise GuardError(f"attestation source run jobs could not be verified (HTTP {response.status})")
        jobs.extend(item for item in response.data["jobs"] if isinstance(item, dict))
        jobs_url = _next_link(response.headers.get("Link"), f"{base}/jobs")
    publish_jobs = [job for job in jobs if job.get("name") == "publish"]
    if len(publish_jobs) != 1:
        raise GuardError("attestation source run must contain exactly one publish job")
    publish_job = publish_jobs[0]
    steps = publish_job.get("steps")
    if not isinstance(steps, list):
        raise GuardError("attestation source publish job omitted step results")
    attest_steps = [step for step in steps if isinstance(step, dict) and step.get("name") == "Attest verified release assets"]
    if len(attest_steps) != 1 or attest_steps[0].get("conclusion") != "success":
        raise GuardError("attestation source run did not successfully execute the release attestation step")
    if not current and (run.get("conclusion") != "success" or publish_job.get("conclusion") != "success"):
        raise GuardError("prior-release provenance did not complete successful publication")


def _validate_record(
    record: dict[str, Any], *, digest: str, repository: str, repository_id: int,
    current_tag: str, current_revision: str, api: GitHubAPI,
    release_cache: dict[str, dict[str, str]], verified_runs: set[tuple[str, str, bool]],
    tag_revision: Callable[[str], str],
) -> str:
    result = record.get("verificationResult")
    if not isinstance(result, dict):
        raise GuardError("GitHub CLI verification result is malformed")
    timestamps = result.get("verifiedTimestamps")
    signature = result.get("signature")
    certificate = signature.get("certificate") if isinstance(signature, dict) else None
    if not isinstance(timestamps, list) or not timestamps or not isinstance(certificate, dict):
        raise GuardError("attestation signature or transparency timestamp evidence is missing")
    if certificate.get("issuer") != ISSUER:
        raise GuardError("attestation issuer is not GitHub Actions OIDC")
    source_repo_id = certificate.get("sourceRepositoryIdentifier")
    if str(source_repo_id) != str(repository_id):
        raise GuardError("attestation certificate repository ID conflicts with the current repository")
    if certificate.get("sourceRepositoryURI") != f"https://github.com/{repository}":
        raise GuardError("attestation certificate source repository is unexpected")
    source_ref = certificate.get("sourceRepositoryRef")
    source_revision = certificate.get("sourceRepositoryDigest")
    if not isinstance(source_ref, str) or not source_ref.startswith("refs/tags/") or not GIT_SHA.fullmatch(str(source_revision)):
        raise GuardError("attestation certificate source ref or revision is missing")
    source_tag = source_ref.removeprefix("refs/tags/")
    if certificate.get("buildConfigURI") != f"https://github.com/{repository}/{WORKFLOW}@{source_ref}":
        raise GuardError("attestation build workflow identity does not match the release workflow and source ref")
    if certificate.get("buildConfigDigest") != source_revision:
        raise GuardError("attestation build configuration digest differs from its source revision")

    statement = result.get("statement")
    if not isinstance(statement, dict) or statement.get("predicateType") != PREDICATE:
        raise GuardError("attestation predicate type is not SLSA provenance v1")
    subjects = statement.get("subject")
    if not isinstance(subjects, list):
        raise GuardError("attestation statement omitted its subject list")
    matching_subjects = [
        subject for subject in subjects
        if isinstance(subject, dict) and isinstance(subject.get("digest"), dict)
        and subject["digest"].get("sha256") == digest
    ]
    if not matching_subjects:
        raise GuardError("cryptographically verified attestation does not bind the candidate file digest")
    if any(not isinstance(subject.get("name"), str) or not subject["name"] for subject in matching_subjects):
        raise GuardError("attestation subject name is missing")

    is_current = source_tag == current_tag and source_revision == current_revision
    if is_current:
        current = True
    else:
        if parse_semver(source_tag) >= parse_semver(current_tag):
            raise GuardError("attestation is from an unexpected or newer release tag")
        if tag_revision(source_tag) != source_revision:
            raise GuardError("prior attestation source revision does not match its immutable source tag")
        current = False

    run_id, run_attempt = _parse_run_url(certificate.get("runInvocationURI"), repository)
    run_key = (f"{run_id}/{run_attempt}", source_tag, current)
    if run_key not in verified_runs:
        _check_run(api, run_id, run_attempt, source_tag, source_revision, current=current)
        verified_runs.add(run_key)

    if not current:
        release_assets = release_cache.get(source_tag)
        if release_assets is None:
            response = api.release(source_tag)
            if response.status != 200 or response.data is None:
                raise GuardError(f"prior attestation source release could not be verified (HTTP {response.status})")
            release = response.data
            if (release.get("tag_name") != source_tag or release.get("draft") is not False
                    or release.get("prerelease") is not False or not release.get("published_at")):
                raise GuardError("prior attestation source is not a published stable release")
            release_assets = _release_assets(release, source_tag)
            release_cache[source_tag] = release_assets
        subject_names = {Path(subject["name"]).name for subject in matching_subjects}
        if not any(release_assets.get(name) == digest for name in subject_names):
            raise GuardError("prior attestation does not correspond to an asset in its published release")
    return "current" if current else "prior"


def _latest_published_prior_release(api: GitHubAPI, current_tag: str, tags: list[str], tag_revision: Callable[[str], str]) -> tuple[str, dict[str, str]]:
    current_version = parse_semver(current_tag)
    eligible = []
    for candidate in tags:
        try:
            version = parse_semver(candidate)
        except GuardError:
            continue
        if version < current_version:
            eligible.append((version, candidate))
    for _, candidate in sorted(eligible, reverse=True):
        response = api.release(candidate)
        if response.status == 404:
            # Repository identity was checked before discovery. A tag may be
            # signed and qualified without ever having a published Release.
            continue
        if response.status != 200 or response.data is None:
            raise GuardError(f"prior stable release discovery failed for {candidate} (HTTP {response.status})")
        release = response.data
        if release.get("tag_name") != candidate:
            raise GuardError("GitHub returned a different release tag during prior-release discovery")
        if release.get("draft") is not False or release.get("prerelease") is not False or not release.get("published_at"):
            continue
        tag_revision(candidate)
        return candidate, _release_assets(release, candidate)
    raise GuardError("no earlier published stable release is available to validate attestation API access")


def _candidate_assets(directory: Path) -> list[Path]:
    root = directory.resolve(strict=True)
    if directory.is_symlink() or not directory.is_dir():
        raise GuardError("candidate release directory must be a real directory")
    files = public_files(directory)
    checksums = directory / CHECKSUM_FILE
    if checksums.is_file() and not checksums.is_symlink():
        files.append(checksums)
    files = sorted(files)
    if not files:
        raise GuardError("candidate release contains no public assets")
    if len(files) > 1024:
        raise GuardError("candidate public asset count exceeds the GitHub attestation subject limit")
    for path in files:
        if path.is_symlink() or not path.is_file() or path.parent.resolve(strict=True) != root:
            raise GuardError("candidate asset inventory contains a symlink or non-file")
        if "\n" in path.name or "\r" in path.name:
            raise GuardError("candidate asset filename contains a line break")
    return files


def plan_attestations(
    directory: Path, tag: str, revision: str, *, api: GitHubAPI,
    verifier: Callable[[Path, bytes, str], list[dict[str, Any]]] = _verified_result,
    tag_revision: Callable[[str], str] = _git_tag_revision,
    expected_repository_id: int | None = None,
) -> dict[str, Any]:
    if api.repository != REPOSITORY:
        raise GuardError("release attestation guard repository mismatch")
    parse_semver(tag)
    if not GIT_SHA.fullmatch(revision):
        raise GuardError("release revision must be a full lowercase Git commit hash")
    repository_id = api.repo_identity()
    if expected_repository_id is not None and repository_id != expected_repository_id:
        raise GuardError("GitHub repository ID does not match the workflow repository context")
    current_tag_revision = tag_revision(tag)
    if current_tag_revision != revision:
        raise GuardError("release tag does not resolve to the candidate revision")

    current_release = api.release(tag)
    if current_release.status == 200:
        raise GuardError("a release already exists for this tag; inspect it with publication_recovery.py before retrying")
    if current_release.status != 404:
        raise GuardError(f"current release state is unknown (HTTP {current_release.status})")

    files = _candidate_assets(directory)
    file_digests = {path: sha256(path) for path in files}
    unique_digests = sorted(set(file_digests.values()))

    # Search stable tags from newest to oldest, skipping signed/qualified tags
    # that never became public GitHub Releases (for example an unpublished RC
    # or patch candidate). API failures other than a confirmed 404 fail closed.
    try:
        tags = subprocess.run(["git", "tag", "--list", "v*"], check=True, capture_output=True, text=True).stdout.splitlines()
    except (OSError, subprocess.CalledProcessError):
        raise GuardError("could not inspect local stable release tags") from None
    prior_tag, prior_assets = _latest_published_prior_release(api, tag, tags, tag_revision)
    control_path = next((path for path in files if path.name == "LICENSE"), None)
    if control_path is None:
        raise GuardError("candidate release omits the shared LICENSE access-control subject")
    license_digest = file_digests[control_path]
    if prior_assets.get("LICENSE") != license_digest:
        raise GuardError("candidate LICENSE does not match the latest published release access-control asset")
    control_entries = api.attestations(license_digest, access_probe=True)
    if not control_entries and not api.attestation_api_confirmed:
        raise GuardError("attestation API access could not be established from an HTTP 200 response")
    control_results = verifier(control_path, api.repository) if control_entries else []
    if len(control_results) != len(control_entries):
        raise GuardError("GitHub CLI verified-attestation inventory does not match the complete API inventory")
    control_verified_runs: set[tuple[str, str, bool]] = set()
    valid_control = False
    for verified in control_results:
        if _validate_record(
            verified, digest=license_digest, repository=api.repository,
            repository_id=repository_id, current_tag=tag,
            current_revision=revision, api=api, release_cache={prior_tag: prior_assets},
            verified_runs=control_verified_runs, tag_revision=tag_revision,
        ) == "prior":
            valid_control = True
    if control_entries and not valid_control:
        raise GuardError("attestation API access probe lacked a verified prior-release provenance record")

    release_cache: dict[str, dict[str, str]] = {prior_tag: prior_assets}
    verified_runs: set[tuple[str, str, bool]] = set()
    by_digest: dict[str, list[Path]] = {}
    for path, digest in file_digests.items():
        by_digest.setdefault(digest, []).append(path)

    decisions: list[dict[str, Any]] = []
    attest_paths: list[str] = []
    for digest in unique_digests:
        entries = control_entries if digest == license_digest else api.attestations(digest)
        kinds: set[str] = set()
        if entries:
            for entry in entries:
                if str(entry.get("repository_id")) != str(repository_id):
                    raise GuardError("attestation collection returned an unexpected repository ID")
            verified_records = control_results if digest == license_digest else verifier(by_digest[digest][0], api.repository)
            if len(verified_records) != len(entries):
                raise GuardError("GitHub CLI verified-attestation inventory does not match the complete API inventory")
            for verified in verified_records:
                kinds.add(_validate_record(
                    verified, digest=digest, repository=api.repository,
                    repository_id=repository_id, current_tag=tag,
                    current_revision=revision, api=api,
                    release_cache=release_cache, verified_runs=verified_runs,
                    tag_revision=tag_revision,
                ))
        state = "none" if not kinds else "mixed" if len(kinds) > 1 else next(iter(kinds))
        needs_current = "current" not in kinds
        if needs_current:
            attest_paths.append(f"dist/{by_digest[digest][0].name}")
        decisions.append({
            "sha256": digest,
            "candidate_files": [f"dist/{path.name}" for path in by_digest[digest]],
            "existing_provenance": state,
            "create_current_release_attestation": needs_current,
        })
    has_current_provenance = any(item["existing_provenance"] in {"current", "mixed"} for item in decisions)
    return {
        "schema_version": 1,
        "repository": api.repository,
        "tag": tag,
        "revision": revision,
        "release_state": "absent",
        "attestation_api_access": "verified-http-200-repository-api",
        "subjects": decisions,
        "subject_paths_to_attest": attest_paths,
        "publication_state": "resume-current-partial-publication" if has_current_provenance else "new-publication",
        "public_writes_performed": False,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--repository", default=REPOSITORY)
    parser.add_argument("--repository-id", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not str(args.repository_id).isdigit():
        raise SystemExit("release attestation guard failed: repository ID is invalid")
    try:
        plan = plan_attestations(
            args.directory, args.tag, args.revision,
            api=GitHubAPI(args.repository, token or ""),
            expected_repository_id=int(args.repository_id),
        )
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        subject_paths = "\n".join(plan["subject_paths_to_attest"])
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8", newline="\n") as output:
            output.write("subject-paths<<CLOUDATTACK_SUBJECT_PATHS\n")
            output.write(subject_paths + "\n")
            output.write("CLOUDATTACK_SUBJECT_PATHS\n")
            output.write(f"has-subjects={'true' if subject_paths else 'false'}\n")
        print(json.dumps({
            "release_state": plan["release_state"],
            "attestation_api_access": plan["attestation_api_access"],
            "subject_count": len(plan["subjects"]),
            "new_attestation_subject_count": len(plan["subject_paths_to_attest"]),
            "prior_attestations_reused_for_provenance": sum(item["existing_provenance"] == "prior" for item in plan["subjects"]),
            "current_attestations_reused": sum(item["existing_provenance"] == "current" for item in plan["subjects"]),
            "assets_without_existing_attestation": sum(item["existing_provenance"] == "none" for item in plan["subjects"]),
            "publication_state": plan["publication_state"],
        }, sort_keys=True))
    except (OSError, GuardError, json.JSONDecodeError) as error:
        raise SystemExit(f"release attestation guard failed: {error}") from None


if __name__ == "__main__":
    main()
