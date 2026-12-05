#!/usr/bin/env python3
"""Fail-closed, read-only registry tag preflight for release publication.

This performs authenticated read requests only. It never pushes, creates,
deletes, or mutates registry content. Credentials and bearer tokens remain in
memory and are never included in returned evidence or diagnostics.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any


REPOSITORY = "ic-governance-systems/cloudattack-community"
REPOSITORY_ID = "1262211584"
DOCKERHUB_NAMESPACE = "chad38"
DOCKERHUB_REPOSITORY = "cloudattack-community"
DOCKERHUB_IMAGE = f"{DOCKERHUB_NAMESPACE}/{DOCKERHUB_REPOSITORY}"
TIMEOUT_SECONDS = 15
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_GITHUB_PAGES = 100
GITHUB_API_VERSION = "2022-11-28"
MANIFEST_TYPES = (
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json",
)
ABSENT = "CONFIRMED_ABSENT"
EXISTS = "EXISTS"
UNKNOWN = "UNKNOWN"


class PreflightError(ValueError):
    """Registry state or identity could not be established safely."""


@dataclass(frozen=True)
class Response:
    status: int
    headers: Any
    body: bytes


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


class HTTPClient:
    """HTTPS-only client with strict host pinning and bounded responses."""

    def __init__(self, opener: Any | None = None):
        self.opener = opener or urllib.request.build_opener(NoRedirect())

    def request(self, url: str, *, allowed_host: str, method: str = "GET", data: bytes | None = None,
                headers: dict[str, str] | None = None, basic_auth: tuple[str, str] | None = None) -> Response:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or parsed.hostname != allowed_host or parsed.port not in (None, 443):
            raise PreflightError("request destination is outside the approved HTTPS registry service")
        if parsed.username or parsed.password or parsed.fragment:
            raise PreflightError("request destination contains disallowed URL components")
        request_headers = {"Accept": "application/json", "User-Agent": "cloudattack-registry-preflight/1"}
        if headers:
            request_headers.update(headers)
        if basic_auth is not None:
            raw = f"{basic_auth[0]}:{basic_auth[1]}".encode("utf-8")
            request_headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
        request = urllib.request.Request(url, data=data, headers=request_headers, method=method)
        try:
            response = self.opener.open(request, timeout=TIMEOUT_SECONDS)
        except urllib.error.HTTPError as error:
            try:
                final = urllib.parse.urlsplit(error.geturl())
                if final.scheme != "https" or final.hostname != allowed_host:
                    raise PreflightError("registry redirected outside its approved HTTPS host") from None
                try:
                    body = error.read(MAX_RESPONSE_BYTES + 1)
                except (urllib.error.URLError, TimeoutError, OSError) as read_error:
                    raise PreflightError(f"registry response failed ({type(read_error).__name__})") from None
                if len(body) > MAX_RESPONSE_BYTES:
                    raise PreflightError("registry response exceeded the 1 MiB limit") from None
                return Response(error.code, error.headers, body)
            finally:
                error.close()
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            # Deliberately omit exception text because transport implementations
            # can include request URLs or credential-bearing details.
            raise PreflightError(f"registry request failed ({type(error).__name__})") from None
        with response:
            try:
                final = urllib.parse.urlsplit(response.geturl())
                if final.scheme != "https" or final.hostname != allowed_host:
                    raise PreflightError("registry redirected outside its approved HTTPS host")
                body = response.read(MAX_RESPONSE_BYTES + 1)
            except (urllib.error.URLError, TimeoutError, OSError) as read_error:
                raise PreflightError(f"registry response failed ({type(read_error).__name__})") from None
            if len(body) > MAX_RESPONSE_BYTES:
                raise PreflightError("registry response exceeded the 1 MiB limit")
            return Response(response.status, response.headers, body)


def _json(response: Response, label: str) -> Any:
    if len(response.body) > MAX_RESPONSE_BYTES:
        raise PreflightError(f"{label} response exceeded the size limit")
    try:
        return json.loads(response.body)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise PreflightError(f"{label} returned malformed JSON") from None


def _github_next(link: str | None, expected_path: str) -> str | None:
    if not link:
        return None
    next_url = None
    for part in link.split(","):
        match = re.fullmatch(r"\s*<([^>]+)>\s*;(.*)", part)
        if not match:
            raise PreflightError("GitHub package inventory pagination is malformed")
        target, parameters = match.groups()
        parsed_parameters = {}
        for parameter in parameters.split(";"):
            item = re.fullmatch(r'\s*([A-Za-z][A-Za-z0-9_-]*)\s*=\s*(?:"([^"]*)"|([^;\s]+))\s*', parameter)
            if not item:
                raise PreflightError("GitHub package inventory pagination parameters are malformed")
            key = item.group(1).lower()
            if key in parsed_parameters:
                raise PreflightError("GitHub package inventory pagination repeats a parameter")
            parsed_parameters[key] = item.group(2) if item.group(2) is not None else item.group(3)
        if "rel" not in parsed_parameters:
            raise PreflightError("GitHub package inventory pagination omitted a relation")
        parsed = urllib.parse.urlsplit(target)
        if parsed.scheme != "https" or parsed.hostname != "api.github.com" or parsed.path != expected_path:
            raise PreflightError("GitHub package inventory pagination left the expected API path")
        if parsed_parameters["rel"] == "next":
            next_url = target
    return next_url


class RegistryPreflight:
    def __init__(self, http: HTTPClient | None = None):
        self.http = http or HTTPClient()

    def _github_identity(self, token: str, repository: str, repository_id: str) -> bool:
        if repository != REPOSITORY or repository_id != REPOSITORY_ID:
            raise PreflightError("GitHub repository identity does not match the approved CloudAttack repository")
        url = f"https://api.github.com/repos/{repository}"
        response = self.http.request(url, allowed_host="api.github.com", headers={
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
            "Accept": "application/vnd.github+json",
        })
        if response.status != 200:
            raise PreflightError(f"GitHub repository identity check failed (HTTP {response.status})")
        repo_data = _json(response, "GitHub repository identity")
        full_name = repo_data.get("full_name") if isinstance(repo_data, dict) else None
        if not isinstance(repo_data, dict) or str(repo_data.get("id")) != repository_id or not isinstance(full_name, str) or full_name.lower() != repository:
            raise PreflightError("GitHub repository identity response is inconsistent")
        return True

    def _github_package_exists(self, token: str) -> bool:
        path = "/orgs/ic-governance-systems/packages"
        url = f"https://api.github.com{path}?package_type=container&per_page=100"
        visited: set[str] = set()
        found = False
        for _ in range(MAX_GITHUB_PAGES):
            if url in visited:
                raise PreflightError("GitHub package inventory pagination repeated a page")
            visited.add(url)
            response = self.http.request(url, allowed_host="api.github.com", headers={
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": GITHUB_API_VERSION,
                "Accept": "application/vnd.github+json",
            })
            if response.status != 200:
                raise PreflightError(f"GitHub package namespace inventory failed (HTTP {response.status})")
            items = _json(response, "GitHub package namespace inventory")
            if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
                raise PreflightError("GitHub package namespace inventory has an unexpected shape")
            for item in items:
                if item.get("package_type") == "container" and str(item.get("name", "")).lower() == "cloudattack-community":
                    owner = item.get("owner")
                    if not isinstance(owner, dict) or str(owner.get("login", "")).lower() != "ic-governance-systems":
                        raise PreflightError("GHCR package inventory returned an unexpected package owner")
                    found = True
            url = _github_next(response.headers.get("Link"), path)
            if url is None:
                return found
        raise PreflightError("GitHub package inventory exceeded the pagination limit")

    @staticmethod
    def _bearer_challenge(value: str | None, *, host: str, realm: str, service: str) -> None:
        if not value or not value.startswith("Bearer "):
            raise PreflightError("registry did not provide the expected Bearer authentication challenge")
        attributes = dict(re.findall(r'([A-Za-z][A-Za-z0-9_-]*)="([^"]*)"', value[len("Bearer "):]))
        if attributes.get("realm") != realm or attributes.get("service") != service:
            raise PreflightError(f"{host} returned an unexpected token-service challenge")

    @staticmethod
    def _ghcr_error_code(response: Response) -> str | None:
        data = _json(response, "GHCR error response")
        errors = data.get("errors") if isinstance(data, dict) else None
        if not isinstance(errors, list) or len(errors) != 1 or not isinstance(errors[0], dict):
            return None
        code = errors[0].get("code")
        return code if isinstance(code, str) else None

    def _ghcr_context(self, token: str, actor: str, repository: str, repository_id: str) -> tuple[str, str, bool, bool]:
        self._github_identity(token, repository, repository_id)
        package_exists = self._github_package_exists(token)
        challenge = self.http.request("https://ghcr.io/v2/", allowed_host="ghcr.io")
        if challenge.status != 401:
            raise PreflightError(f"GHCR registry identity probe returned HTTP {challenge.status}, expected an auth challenge")
        self._bearer_challenge(challenge.headers.get("WWW-Authenticate"), host="GHCR",
                               realm="https://ghcr.io/token", service="ghcr.io")
        scope = f"repository:{repository.lower()}:pull,push"
        token_url = "https://ghcr.io/token?" + urllib.parse.urlencode({"service": "ghcr.io", "scope": scope})
        credential_request = self.http.request(token_url, allowed_host="ghcr.io", basic_auth=(actor, token))
        if credential_request.status != 200:
            raise PreflightError(f"GHCR token exchange failed (HTTP {credential_request.status})")
        token_data = _json(credential_request, "GHCR token exchange")
        bearer = (token_data.get("token") or token_data.get("access_token")) if isinstance(token_data, dict) else None
        if not isinstance(bearer, str) or not bearer:
            raise PreflightError("GHCR token exchange omitted its bearer token")
        tags_url = f"https://ghcr.io/v2/{repository.lower()}/tags/list?n=1"
        tags_response = self.http.request(tags_url, allowed_host="ghcr.io", headers={"Authorization": f"Bearer {bearer}"})
        if tags_response.status == 200:
            tags_data = _json(tags_response, "GHCR repository access check")
            if not isinstance(tags_data, dict) or tags_data.get("name", "").lower() != repository.lower() or not isinstance(tags_data.get("tags"), list):
                raise PreflightError("GHCR repository access response has an inconsistent identity")
            return bearer, repository.lower(), package_exists, True
        if tags_response.status == 404 and self._ghcr_error_code(tags_response) == "NAME_UNKNOWN" and not package_exists:
            # First package creation is safe only because the GitHub API
            # inventory completed successfully, the repository ID is exact,
            # the image path is that repository's slug, and this workflow's
            # publish job has packages:write.
            return bearer, repository.lower(), False, False
        raise PreflightError(f"GHCR authenticated repository access is unknown (HTTP {tags_response.status})")

    def _ghcr_probe(self, bearer: str, repository: str, package_exists: bool, repository_access: bool, tag: str) -> str:
        if not repository_access and not package_exists:
            return ABSENT
        if not repository_access:
            return UNKNOWN
        auth = {"Authorization": f"Bearer {bearer}", "Accept": ", ".join(MANIFEST_TYPES)}
        path = f"https://ghcr.io/v2/{repository}/manifests/{urllib.parse.quote(tag, safe='._-')}"
        response = self.http.request(path, allowed_host="ghcr.io", headers=auth)
        if response.status == 200:
            media_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip()
            if media_type not in MANIFEST_TYPES:
                raise PreflightError(f"GHCR returned an unsupported manifest media type for {tag}")
            body = _json(response, "GHCR manifest")
            if not isinstance(body, dict) or body.get("schemaVersion") != 2:
                raise PreflightError(f"GHCR returned an invalid manifest for {tag}")
            body_type = body.get("mediaType")
            if body_type != media_type:
                raise PreflightError(f"GHCR manifest header and body media types disagree for {tag}")
            return EXISTS
        if response.status != 404:
            return UNKNOWN
        code = self._ghcr_error_code(response)
        if code == "MANIFEST_UNKNOWN" and repository_access:
            return ABSENT
        return UNKNOWN

    def _dockerhub_context(self, username: str, password: str) -> tuple[str, str]:
        body = json.dumps({"identifier": username, "secret": password}).encode("utf-8")
        response = self.http.request("https://hub.docker.com/v2/auth/token", allowed_host="hub.docker.com",
                                     method="POST", data=body,
                                     headers={"Content-Type": "application/json", "Accept": "application/json"})
        if response.status != 200:
            raise PreflightError(f"Docker Hub token exchange failed (HTTP {response.status})")
        token_data = _json(response, "Docker Hub token exchange")
        token = token_data.get("access_token") if isinstance(token_data, dict) else None
        if not isinstance(token, str) or not token:
            raise PreflightError("Docker Hub token exchange omitted its access token")
        repository_url = "https://hub.docker.com/v2/namespaces/chad38/repositories/cloudattack-community/"
        repo_response = self.http.request(repository_url, allowed_host="hub.docker.com", headers={"Authorization": f"Bearer {token}"})
        if repo_response.status != 200:
            raise PreflightError(f"Docker Hub repository identity/access check failed (HTTP {repo_response.status})")
        repo_data = _json(repo_response, "Docker Hub repository identity")
        if not isinstance(repo_data, dict) or str(repo_data.get("namespace", "")).lower() != DOCKERHUB_NAMESPACE or str(repo_data.get("name", "")).lower() != DOCKERHUB_REPOSITORY:
            raise PreflightError("Docker Hub repository identity response is inconsistent")
        registry_challenge = self.http.request("https://registry-1.docker.io/v2/", allowed_host="registry-1.docker.io")
        if registry_challenge.status != 401:
            raise PreflightError(f"Docker Hub registry identity probe returned HTTP {registry_challenge.status}, expected an auth challenge")
        self._bearer_challenge(registry_challenge.headers.get("WWW-Authenticate"), host="Docker Hub",
                               realm="https://auth.docker.io/token", service="registry.docker.io")
        scope = f"repository:{DOCKERHUB_IMAGE}:pull"
        token_url = "https://auth.docker.io/token?" + urllib.parse.urlencode({
            "service": "registry.docker.io", "scope": scope,
        })
        token_response = self.http.request(token_url, allowed_host="auth.docker.io", basic_auth=(username, password))
        if token_response.status != 200:
            raise PreflightError(f"Docker Hub registry token exchange failed (HTTP {token_response.status})")
        registry_data = _json(token_response, "Docker Hub registry token exchange")
        registry_token = (registry_data.get("token") or registry_data.get("access_token")) if isinstance(registry_data, dict) else None
        if not isinstance(registry_token, str) or not registry_token:
            raise PreflightError("Docker Hub registry token exchange omitted its bearer token")
        access_url = f"https://registry-1.docker.io/v2/{DOCKERHUB_IMAGE}/tags/list?n=1"
        access_response = self.http.request(access_url, allowed_host="registry-1.docker.io",
                                            headers={"Authorization": f"Bearer {registry_token}"})
        if access_response.status != 200:
            raise PreflightError(f"Docker Hub authenticated repository access is unknown (HTTP {access_response.status})")
        access_data = _json(access_response, "Docker Hub registry repository access check")
        if not isinstance(access_data, dict) or str(access_data.get("name", "")).lower() != DOCKERHUB_IMAGE or not isinstance(access_data.get("tags"), list):
            raise PreflightError("Docker Hub registry access response has an inconsistent identity")
        return registry_token, DOCKERHUB_IMAGE

    def _dockerhub_probe(self, token: str, tag: str) -> str:
        url = f"https://registry-1.docker.io/v2/{DOCKERHUB_IMAGE}/manifests/{urllib.parse.quote(tag, safe='._-')}"
        response = self.http.request(url, allowed_host="registry-1.docker.io", headers={
            "Authorization": f"Bearer {token}", "Accept": ", ".join(MANIFEST_TYPES),
        })
        if response.status == 200:
            media_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip()
            if media_type not in MANIFEST_TYPES:
                raise PreflightError(f"Docker Hub returned an unsupported manifest media type for {tag}")
            data = _json(response, "Docker Hub manifest")
            if not isinstance(data, dict) or data.get("schemaVersion") != 2 or data.get("mediaType") != media_type:
                raise PreflightError(f"Docker Hub returned an invalid manifest for {tag}")
            return EXISTS
        if response.status == 404:
            data = _json(response, "Docker Hub not-found response")
            errors = data.get("errors") if isinstance(data, dict) else None
            if isinstance(errors, list) and len(errors) == 1 and isinstance(errors[0], dict) and errors[0].get("code") == "MANIFEST_UNKNOWN":
                # The authenticated Hub API and registry tags/list requests
                # already verified repository identity and access.
                return ABSENT
        return UNKNOWN

    @staticmethod
    def _tags(tag: str, tag_set: str, architecture: str | None) -> list[str]:
        if not re.fullmatch(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", tag):
            raise PreflightError("registry preflight requires a stable semantic release tag")
        if tag_set == "all":
            return [f"{tag}-amd64", f"{tag}-arm64", tag]
        if tag_set == "indexes":
            return [tag]
        if tag_set == "platform":
            if architecture not in {"amd64", "arm64"}:
                raise PreflightError("platform preflight requires architecture amd64 or arm64")
            return [f"{tag}-{architecture}"]
        raise PreflightError("unknown registry preflight tag set")

    def preflight(self, *, tag: str, tag_set: str, architecture: str | None,
                  repository: str, repository_id: str, actor: str, github_token: str,
                  dockerhub_username: str, dockerhub_token: str) -> list[dict[str, str]]:
        if not github_token or not dockerhub_token or not actor or not dockerhub_username:
            raise PreflightError("required authenticated registry credentials are unavailable")
        tags = self._tags(tag, tag_set, architecture)
        try:
            ghcr_context = self._ghcr_context(github_token, actor, repository, repository_id)
        except PreflightError:
            ghcr_context = None
        try:
            dockerhub_context = self._dockerhub_context(dockerhub_username, dockerhub_token)
        except PreflightError:
            dockerhub_context = None
        results = []
        for registry, context, probe in (
            (f"ghcr.io/{REPOSITORY}", ghcr_context,
             lambda ctx, image_tag: self._ghcr_probe(ctx[0], ctx[1], ctx[2], ctx[3], image_tag)),
            (f"docker.io/{DOCKERHUB_NAMESPACE}/{DOCKERHUB_REPOSITORY}", dockerhub_context,
             lambda ctx, image_tag: self._dockerhub_probe(ctx[0], image_tag)),
        ):
            for image_tag in tags:
                if context is None:
                    state = UNKNOWN
                else:
                    try:
                        state = probe(context, image_tag)
                    except PreflightError:
                        state = UNKNOWN
                results.append({"registry": registry, "tag": image_tag, "state": state})
        return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-tag", required=True)
    parser.add_argument("--tag-set", choices=("all", "platform", "indexes"), default="all")
    parser.add_argument("--architecture", choices=("amd64", "arm64"))
    parser.add_argument("--output", required=False)
    args = parser.parse_args()
    try:
        results = RegistryPreflight().preflight(
            tag=args.release_tag, tag_set=args.tag_set, architecture=args.architecture,
            repository=os.environ.get("GITHUB_REPOSITORY", ""),
            repository_id=os.environ.get("GITHUB_REPOSITORY_ID", ""),
            actor=os.environ.get("GITHUB_ACTOR", ""),
            github_token=os.environ.get("GH_TOKEN", ""),
            dockerhub_username=os.environ.get("DOCKERHUB_USERNAME", ""),
            dockerhub_token=os.environ.get("DOCKERHUB_TOKEN", ""),
        )
    except PreflightError as error:
        raise SystemExit(f"registry preflight UNKNOWN: {error}") from None
    summary = {"schema_version": 1, "release_tag": args.release_tag, "results": results}
    text = json.dumps(summary, sort_keys=True, indent=2) + "\n"
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="\n") as target:
            target.write(text)
    print(text, end="")
    if any(item["state"] != ABSENT for item in results):
        raise SystemExit("registry preflight blocked: every destination must be CONFIRMED_ABSENT")


if __name__ == "__main__":
    main()
