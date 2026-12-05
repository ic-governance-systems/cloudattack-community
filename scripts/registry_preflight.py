#!/usr/bin/env python3
"""Fail-closed, read-only registry tag preflight for release publication.

This performs authenticated read requests only. It never pushes, creates,
deletes, or mutates registry content. Credentials and bearer tokens remain in
memory and are never included in returned evidence or diagnostics. A successful
read-only preflight does not prove that later registry writes will be allowed.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any


REPOSITORY = "ic-governance-systems/cloudattack-community"
REPOSITORY_ID = "1262211584"
GITHUB_OWNER = "ic-governance-systems"
GITHUB_OWNER_ID = "291577855"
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
IMAGE_MANIFEST_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}
REGISTRY_ERROR_CODES = {
    "BLOB_UNKNOWN", "BLOB_UPLOAD_INVALID", "BLOB_UPLOAD_UNKNOWN", "DIGEST_INVALID",
    "MANIFEST_BLOB_UNKNOWN", "MANIFEST_INVALID", "MANIFEST_UNKNOWN", "MANIFEST_UNVERIFIED",
    "NAME_INVALID", "NAME_UNKNOWN", "SIZE_INVALID", "UNAUTHORIZED", "DENIED",
    "UNSUPPORTED", "TOOMANYREQUESTS",
}
ABSENT = "CONFIRMED_ABSENT"
EXISTS = "EXISTS"
UNKNOWN = "UNKNOWN"
EXISTING_REPOSITORY = "EXISTING_REPOSITORY"
VERIFIED_EMPTY_REPOSITORY = "VERIFIED_EMPTY_REPOSITORY"
VERIFIED_ABSENT_PACKAGE = "VERIFIED_ABSENT_PACKAGE"
REPOSITORY_UNKNOWN = "UNKNOWN"


class PreflightError(ValueError):
    """Registry state or identity could not be established safely."""

    def __init__(self, message: str, diagnostic: dict[str, Any] | None = None):
        super().__init__(message)
        self.diagnostic = diagnostic or _diagnostic(
            provider="unknown", operation="preflight", reason_code="INTERNAL_ERROR",
            auth_stage="not_started",
        )


def _diagnostic(*, provider: str, operation: str | None, reason_code: str,
                http_status: int | None = None, registry_error_code: str | None = None,
                auth_stage: str | None = None, repository_identity: str = "NOT_ATTEMPTED",
                manifest_result: str = "NOT_ATTEMPTED") -> dict[str, Any]:
    return {
        "provider": provider,
        "failed_operation": operation,
        "reason_code": reason_code,
        "http_status": http_status,
        "registry_error_code": registry_error_code,
        "authentication_stage": auth_stage,
        "repository_identity_verification": repository_identity,
        "manifest_verification_result": manifest_result,
    }


def _failure(message: str, *, provider: str, operation: str, reason_code: str,
             http_status: int | None = None, registry_error_code: str | None = None,
             auth_stage: str | None = None, repository_identity: str = "NOT_ATTEMPTED",
             manifest_result: str = "NOT_ATTEMPTED") -> PreflightError:
    return PreflightError(message, _diagnostic(
        provider=provider, operation=operation, reason_code=reason_code,
        http_status=http_status, registry_error_code=registry_error_code,
        auth_stage=auth_stage, repository_identity=repository_identity,
        manifest_result=manifest_result,
    ))


def _reason_for_status(status: int, *, auth_stage: str | None = None) -> str:
    if status == 401:
        return "AUTHENTICATION_FAILED"
    if status == 403:
        return "TOKEN_SCOPE_INSUFFICIENT" if auth_stage in {"registry_token_exchange", "registry_repository_access", "manifest_query"} else "AUTHORIZATION_FAILED"
    if status == 429:
        return "RATE_LIMITED"
    if status == 408:
        return "NETWORK_TIMEOUT"
    if status in {500, 502, 503, 504}:
        return "REGISTRY_SERVER_ERROR"
    if 300 <= status < 400:
        return "UNEXPECTED_REDIRECT"
    if status == 404:
        if auth_stage in {"github_api", "hub_management_api", "registry_repository_access"}:
            return "REPOSITORY_IDENTITY_UNVERIFIED"
        return "REPOSITORY_NOT_FOUND"
    return "INTERNAL_ERROR"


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
                headers: dict[str, str] | None = None, basic_auth: tuple[str, str] | None = None,
                provider: str = "unknown", operation: str = "http_request",
                auth_stage: str = "request", repository_identity: str = "NOT_ATTEMPTED",
                manifest_result: str = "NOT_ATTEMPTED") -> Response:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or parsed.hostname != allowed_host or parsed.port not in (None, 443):
            raise _failure("request destination is outside the approved HTTPS registry service",
                           provider=provider, operation=operation, reason_code="UNEXPECTED_REDIRECT",
                           auth_stage=auth_stage, repository_identity=repository_identity,
                           manifest_result=manifest_result)
        if parsed.username or parsed.password or parsed.fragment:
            raise _failure("request destination contains disallowed URL components", provider=provider,
                           operation=operation, reason_code="INTERNAL_ERROR", auth_stage=auth_stage,
                           repository_identity=repository_identity, manifest_result=manifest_result)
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
                    raise _failure("registry redirected outside its approved HTTPS host", provider=provider,
                                   operation=operation, reason_code="UNEXPECTED_REDIRECT", http_status=error.code,
                                   auth_stage=auth_stage, repository_identity=repository_identity,
                                   manifest_result=manifest_result) from None
                if 300 <= error.code < 400:
                    raise _failure("registry returned a redirect which was not followed", provider=provider,
                                   operation=operation, reason_code="UNEXPECTED_REDIRECT", http_status=error.code,
                                   auth_stage=auth_stage, repository_identity=repository_identity,
                                   manifest_result=manifest_result) from None
                try:
                    body = error.read(MAX_RESPONSE_BYTES + 1)
                except (urllib.error.URLError, TimeoutError, OSError) as read_error:
                    raise _transport_failure(read_error, provider=provider, operation=operation,
                                             auth_stage=auth_stage, repository_identity=repository_identity,
                                             manifest_result=manifest_result) from None
                if len(body) > MAX_RESPONSE_BYTES:
                    raise _failure("registry response exceeded the 1 MiB limit", provider=provider,
                                   operation=operation, reason_code="RESPONSE_SCHEMA_INVALID", http_status=error.code,
                                   auth_stage=auth_stage, repository_identity=repository_identity,
                                   manifest_result=manifest_result) from None
                return Response(error.code, error.headers, body)
            finally:
                error.close()
        except PreflightError:
            raise
        except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError) as error:
            raise _transport_failure(error, provider=provider, operation=operation,
                                     auth_stage=auth_stage, repository_identity=repository_identity,
                                     manifest_result=manifest_result) from None
        with response:
            try:
                final = urllib.parse.urlsplit(response.geturl())
                if final.scheme != "https" or final.hostname != allowed_host:
                    raise _failure("registry redirected outside its approved HTTPS host", provider=provider,
                                   operation=operation, reason_code="UNEXPECTED_REDIRECT", http_status=response.status,
                                   auth_stage=auth_stage, repository_identity=repository_identity,
                                   manifest_result=manifest_result)
                body = response.read(MAX_RESPONSE_BYTES + 1)
            except PreflightError:
                raise
            except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError) as read_error:
                raise _transport_failure(read_error, provider=provider, operation=operation,
                                         auth_stage=auth_stage, repository_identity=repository_identity,
                                         manifest_result=manifest_result) from None
            if len(body) > MAX_RESPONSE_BYTES:
                raise _failure("registry response exceeded the 1 MiB limit", provider=provider,
                               operation=operation, reason_code="RESPONSE_SCHEMA_INVALID", http_status=response.status,
                               auth_stage=auth_stage, repository_identity=repository_identity,
                               manifest_result=manifest_result)
            return Response(response.status, response.headers, body)


def _transport_failure(error: BaseException, *, provider: str, operation: str, auth_stage: str,
                       repository_identity: str, manifest_result: str) -> PreflightError:
    reason = error
    if isinstance(error, urllib.error.URLError):
        reason = error.reason
    if isinstance(reason, ssl.SSLError):
        code = "TLS_VERIFICATION_FAILED"
    elif isinstance(reason, socket.gaierror):
        code = "DNS_RESOLUTION_FAILED"
    elif isinstance(reason, (TimeoutError,)) or isinstance(reason, OSError) and getattr(reason, "errno", None) in {60, 110, 10060}:
        code = "NETWORK_TIMEOUT"
    else:
        code = "NETWORK_ERROR"
    return _failure("registry request failed", provider=provider, operation=operation,
                    reason_code=code, auth_stage=auth_stage,
                    repository_identity=repository_identity, manifest_result=manifest_result)


def _json(response: Response, label: str, *, provider: str = "unknown", operation: str = "response_decode",
          auth_stage: str | None = None, repository_identity: str = "NOT_ATTEMPTED",
          manifest_result: str = "NOT_ATTEMPTED") -> Any:
    if len(response.body) > MAX_RESPONSE_BYTES:
        raise _failure(f"{label} response exceeded the size limit", provider=provider,
                       operation=operation, reason_code="RESPONSE_SCHEMA_INVALID",
                       http_status=response.status, auth_stage=auth_stage,
                       repository_identity=repository_identity, manifest_result=manifest_result)
    try:
        return json.loads(response.body)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise _failure(f"{label} returned malformed JSON", provider=provider,
                       operation=operation, reason_code="RESPONSE_SCHEMA_INVALID",
                       http_status=response.status, auth_stage=auth_stage,
                       repository_identity=repository_identity, manifest_result=manifest_result) from None


def _registry_error_code(response: Response) -> str | None:
    try:
        data = json.loads(response.body)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    errors = data.get("errors") if isinstance(data, dict) else None
    if not isinstance(errors, list) or len(errors) != 1 or not isinstance(errors[0], dict):
        return None
    code = errors[0].get("code")
    if isinstance(code, str) and code in REGISTRY_ERROR_CODES:
        return code


def _verify_published_manifest(response: Response, body: dict[str, Any], *, provider: str,
                                expected_config_digest: str | None,
                                expected_manifest_digest: str | None) -> dict[str, str]:
    """Bind a visible post-push manifest to the push digest and qualified config."""
    if expected_config_digest is None and expected_manifest_digest is None:
        return {}
    if not isinstance(expected_config_digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", expected_config_digest):
        raise _failure("qualified image configuration digest is missing or invalid", provider=provider,
                       operation="published_manifest_verification", reason_code="RESPONSE_SCHEMA_INVALID",
                       http_status=response.status, auth_stage="manifest_query",
                       repository_identity="VERIFIED_REGISTRY_REPOSITORY", manifest_result="FAILED")
    if body.get("mediaType") not in IMAGE_MANIFEST_TYPES:
        raise _failure("published platform reference is not an image manifest", provider=provider,
                       operation="published_manifest_verification", reason_code="MANIFEST_RESPONSE_UNEXPECTED",
                       http_status=response.status, auth_stage="manifest_query",
                       repository_identity="VERIFIED_REGISTRY_REPOSITORY", manifest_result="FAILED")
    config = body.get("config")
    if not isinstance(config, dict) or config.get("digest") != expected_config_digest:
        raise _failure("published image configuration does not match the qualified executable identity",
                       provider=provider, operation="published_manifest_verification",
                       reason_code="MANIFEST_RESPONSE_UNEXPECTED", http_status=response.status,
                       auth_stage="manifest_query", repository_identity="VERIFIED_REGISTRY_REPOSITORY",
                       manifest_result="FAILED")
    header_digest = response.headers.get("Docker-Content-Digest")
    body_digest = "sha256:" + hashlib.sha256(response.body).hexdigest()
    if (not isinstance(header_digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", header_digest)
            or header_digest != body_digest
            or (expected_manifest_digest is not None and header_digest != expected_manifest_digest)):
        raise _failure("published manifest digest is missing or inconsistent with the response and push result",
                       provider=provider, operation="published_manifest_verification",
                       reason_code="MANIFEST_RESPONSE_UNEXPECTED", http_status=response.status,
                       auth_stage="manifest_query", repository_identity="VERIFIED_REGISTRY_REPOSITORY",
                       manifest_result="FAILED")
    return {"manifest_digest": header_digest, "config_digest": expected_config_digest}


def _http_failure(response: Response, *, provider: str, operation: str, auth_stage: str,
                  repository_identity: str = "NOT_ATTEMPTED", manifest_result: str = "NOT_ATTEMPTED",
                  token_exchange: bool = False, reason_code: str | None = None,
                  message: str = "registry operation did not establish a safe result") -> PreflightError:
    status = response.status
    if token_exchange and reason_code is None:
        if status == 401:
            reason_code = "AUTHENTICATION_FAILED"
        elif status == 403:
            reason_code = "TOKEN_SCOPE_INSUFFICIENT" if auth_stage == "registry_token_exchange" else "AUTHORIZATION_FAILED"
        elif status == 429:
            reason_code = "RATE_LIMITED"
        elif status in {500, 502, 503, 504}:
            reason_code = "REGISTRY_SERVER_ERROR"
        elif 300 <= status < 400:
            reason_code = "UNEXPECTED_REDIRECT"
        else:
            reason_code = "TOKEN_EXCHANGE_FAILED"
    if reason_code is None:
        reason_code = _reason_for_status(status, auth_stage=auth_stage)
    return _failure(message, provider=provider, operation=operation,
                    reason_code=reason_code, http_status=status,
                    registry_error_code=_registry_error_code(response), auth_stage=auth_stage,
                    repository_identity=repository_identity, manifest_result=manifest_result)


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


def _hub_next(next_url: Any, *, expected_path: str) -> str | None:
    """Validate Docker Hub pagination without following arbitrary URLs."""
    if next_url is None:
        return None
    if not isinstance(next_url, str) or not next_url:
        raise PreflightError("Docker Hub pagination URL is malformed")
    parsed = urllib.parse.urlsplit(next_url)
    if (parsed.scheme != "https" or parsed.hostname != "hub.docker.com"
            or parsed.port not in (None, 443) or parsed.path != expected_path
            or parsed.username or parsed.password or parsed.fragment):
        raise PreflightError("Docker Hub pagination left the expected API path")
    query = urllib.parse.parse_qs(parsed.query, strict_parsing=True)
    if set(query) - {"page", "page_size"} or any(len(values) != 1 for values in query.values()):
        raise PreflightError("Docker Hub pagination parameters are unexpected")
    if "page" not in query or "page_size" not in query:
        raise PreflightError("Docker Hub pagination omitted page information")
    try:
        page, page_size = int(query["page"][0]), int(query["page_size"][0])
    except ValueError:
        raise PreflightError("Docker Hub pagination parameters are invalid") from None
    if page < 1 or not 1 <= page_size <= 100:
        raise PreflightError("Docker Hub pagination parameters are outside limits")
    return next_url


class RegistryPreflight:
    def __init__(self, http: HTTPClient | None = None):
        self.http = http or HTTPClient()

    def _github_identity(self, token: str, repository: str, repository_id: str) -> tuple[str, str, str]:
        if repository != REPOSITORY or repository_id != REPOSITORY_ID:
            raise _failure("GitHub repository identity does not match the approved CloudAttack repository",
                           provider="ghcr", operation="github_repository_identity",
                           reason_code="REPOSITORY_IDENTITY_UNVERIFIED", auth_stage="github_api",
                           repository_identity="FAILED")
        url = f"https://api.github.com/repos/{repository}"
        response = self.http.request(url, allowed_host="api.github.com", headers={
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
            "Accept": "application/vnd.github+json",
        }, provider="ghcr", operation="github_repository_identity", auth_stage="github_api")
        if response.status != 200:
            reason = "REPOSITORY_IDENTITY_UNVERIFIED" if response.status == 404 else _reason_for_status(response.status, auth_stage="github_api")
            raise _http_failure(response, provider="ghcr", operation="github_repository_identity",
                                auth_stage="github_api", reason_code=reason)
        repo_data = _json(response, "GitHub repository identity", provider="ghcr",
                          operation="github_repository_identity", auth_stage="github_api")
        full_name = repo_data.get("full_name") if isinstance(repo_data, dict) else None
        owner = repo_data.get("owner") if isinstance(repo_data, dict) else None
        if (not isinstance(repo_data, dict) or str(repo_data.get("id")) != repository_id
                or not isinstance(full_name, str) or full_name.lower() != repository
                or not isinstance(owner, dict)
                or str(owner.get("login", "")).lower() != GITHUB_OWNER
                or str(owner.get("id")) != GITHUB_OWNER_ID
                or owner.get("type") != "User"):
            raise _failure("GitHub repository identity response is inconsistent", provider="ghcr",
                           operation="github_repository_identity", reason_code="REPOSITORY_IDENTITY_UNVERIFIED",
                           http_status=response.status, auth_stage="github_api", repository_identity="FAILED")
        return owner["type"], owner["login"], str(owner["id"])

    def _github_package_inventory(self, token: str, *, account_type: str,
                                   credential_kind: str) -> str:
        # GITHUB_TOKEN is scoped to the workflow repository. It is not the
        # owner's authenticated-user credential and cannot prove that a
        # personal namespace's package inventory is complete. Registry access
        # may still prove an existing package; absence remains UNKNOWN.
        if credential_kind == "actions_github_token":
            return REPOSITORY_UNKNOWN
        if account_type == "User":
            identity = self.http.request("https://api.github.com/user", allowed_host="api.github.com", headers={
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": GITHUB_API_VERSION,
                "Accept": "application/vnd.github+json",
            }, provider="ghcr", operation="github_authenticated_user", auth_stage="github_api",
                repository_identity="VERIFIED_SOURCE_REPOSITORY")
            if identity.status != 200:
                raise _http_failure(identity, provider="ghcr", operation="github_authenticated_user",
                                    auth_stage="github_api", repository_identity="VERIFIED_SOURCE_REPOSITORY")
            identity_data = _json(identity, "GitHub authenticated user", provider="ghcr",
                                  operation="github_authenticated_user", auth_stage="github_api",
                                  repository_identity="VERIFIED_SOURCE_REPOSITORY")
            if (not isinstance(identity_data, dict)
                    or str(identity_data.get("login", "")).lower() != GITHUB_OWNER
                    or str(identity_data.get("id")) != GITHUB_OWNER_ID
                    or identity_data.get("type") != "User"):
                raise _failure("GitHub token principal does not match the personal package namespace",
                               provider="ghcr", operation="github_authenticated_user",
                               reason_code="REPOSITORY_IDENTITY_UNVERIFIED", http_status=identity.status,
                               auth_stage="github_api", repository_identity="FAILED")
            path = "/user/packages"
        elif account_type == "Organization":
            path = f"/orgs/{GITHUB_OWNER}/packages"
        else:
            raise _failure("GitHub package namespace type is unsupported", provider="ghcr",
                           operation="github_package_inventory", reason_code="REPOSITORY_IDENTITY_UNVERIFIED",
                           auth_stage="github_api", repository_identity="FAILED")
        url = f"https://api.github.com{path}?package_type=container&per_page=100"
        visited: set[str] = set()
        found = False
        for _ in range(MAX_GITHUB_PAGES):
            if url in visited:
                raise _failure("GitHub package inventory pagination repeated a page", provider="ghcr",
                               operation="github_package_inventory", reason_code="RESPONSE_SCHEMA_INVALID",
                               auth_stage="github_api", repository_identity="VERIFIED")
            visited.add(url)
            response = self.http.request(url, allowed_host="api.github.com", headers={
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": GITHUB_API_VERSION,
                "Accept": "application/vnd.github+json",
            }, provider="ghcr", operation="github_package_inventory", auth_stage="github_api",
                repository_identity="VERIFIED_SOURCE_REPOSITORY")
            if response.status != 200:
                raise _http_failure(response, provider="ghcr", operation="github_package_inventory",
                                    auth_stage="github_api", repository_identity="VERIFIED_SOURCE_REPOSITORY")
            items = _json(response, "GitHub package namespace inventory", provider="ghcr",
                          operation="github_package_inventory", auth_stage="github_api",
                          repository_identity="VERIFIED_SOURCE_REPOSITORY")
            if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
                raise _failure("GitHub package namespace inventory has an unexpected shape", provider="ghcr",
                               operation="github_package_inventory", reason_code="RESPONSE_SCHEMA_INVALID",
                               http_status=response.status, auth_stage="github_api",
                               repository_identity="VERIFIED_SOURCE_REPOSITORY")
            for item in items:
                if item.get("package_type") == "container" and str(item.get("name", "")).lower() == "cloudattack-community":
                    owner = item.get("owner")
                    if (not isinstance(owner, dict)
                            or str(owner.get("login", "")).lower() != GITHUB_OWNER
                            or str(owner.get("id")) != GITHUB_OWNER_ID
                            or owner.get("type") != "User"):
                        raise _failure("GHCR package inventory returned an unexpected package owner",
                                       provider="ghcr", operation="github_package_inventory",
                                       reason_code="REPOSITORY_IDENTITY_UNVERIFIED", http_status=response.status,
                                       auth_stage="github_api", repository_identity="FAILED")
                    found = True
            try:
                url = _github_next(response.headers.get("Link"), path)
            except PreflightError:
                raise _failure("GitHub package inventory pagination was invalid", provider="ghcr",
                               operation="github_package_inventory", reason_code="RESPONSE_SCHEMA_INVALID",
                               http_status=response.status, auth_stage="github_api",
                               repository_identity="VERIFIED_SOURCE_REPOSITORY") from None
            if url is None:
                if found:
                    self._verify_github_package_repository(token, account_type=account_type)
                    return EXISTING_REPOSITORY
                # The user namespace endpoint inventories packages owned by
                # that exact authenticated user. For organization endpoints,
                # an empty list is only the set readable by this caller and
                # therefore is not sufficient evidence of package absence.
                return VERIFIED_ABSENT_PACKAGE if account_type == "User" else REPOSITORY_UNKNOWN
        raise _failure("GitHub package inventory exceeded the pagination limit", provider="ghcr",
                       operation="github_package_inventory", reason_code="RESPONSE_SCHEMA_INVALID",
                       auth_stage="github_api", repository_identity="VERIFIED_SOURCE_REPOSITORY")

    def _verify_github_package_repository(self, token: str, *, account_type: str) -> None:
        if account_type == "User":
            path = "/user/packages/container/cloudattack-community"
        elif account_type == "Organization":
            path = f"/orgs/{GITHUB_OWNER}/packages/container/cloudattack-community"
        else:
            raise _failure("GitHub package owner type is unsupported", provider="ghcr",
                           operation="github_package_repository_association",
                           reason_code="REPOSITORY_IDENTITY_UNVERIFIED", auth_stage="github_api",
                           repository_identity="FAILED")
        response = self.http.request(f"https://api.github.com{path}", allowed_host="api.github.com", headers={
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
            "Accept": "application/vnd.github+json",
        }, provider="ghcr", operation="github_package_repository_association", auth_stage="github_api",
            repository_identity="VERIFIED_SOURCE_REPOSITORY")
        if response.status != 200:
            raise _http_failure(response, provider="ghcr", operation="github_package_repository_association",
                                auth_stage="github_api", repository_identity="VERIFIED_SOURCE_REPOSITORY")
        package = _json(response, "GitHub package association", provider="ghcr",
                        operation="github_package_repository_association", auth_stage="github_api",
                        repository_identity="VERIFIED_SOURCE_REPOSITORY")
        owner = package.get("owner") if isinstance(package, dict) else None
        repository = package.get("repository") if isinstance(package, dict) else None
        repository_owner = repository.get("owner") if isinstance(repository, dict) else None
        if (not isinstance(package, dict) or package.get("package_type") != "container"
                or str(package.get("name", "")).lower() != "cloudattack-community"
                or not isinstance(owner, dict)
                or str(owner.get("login", "")).lower() != GITHUB_OWNER
                or str(owner.get("id")) != GITHUB_OWNER_ID
                or owner.get("type") != account_type
                or not isinstance(repository, dict)
                or str(repository.get("id")) != REPOSITORY_ID
                or str(repository.get("full_name", "")).lower() != REPOSITORY
                or not isinstance(repository_owner, dict)
                or str(repository_owner.get("login", "")).lower() != GITHUB_OWNER
                or str(repository_owner.get("id")) != GITHUB_OWNER_ID
                or repository_owner.get("type") != account_type):
            raise _failure("GitHub container package is not verifiably associated with the approved source repository",
                           provider="ghcr", operation="github_package_repository_association",
                           reason_code="REPOSITORY_IDENTITY_UNVERIFIED", http_status=response.status,
                           auth_stage="github_api", repository_identity="FAILED")

    @staticmethod
    def _bearer_challenge(value: str | None, *, host: str, realm: str, service: str,
                          provider: str = "unknown", operation: str = "registry_auth_challenge",
                          http_status: int | None = None, repository_identity: str = "NOT_ATTEMPTED") -> None:
        if not value or not value.startswith("Bearer "):
            raise _failure("registry did not provide the expected Bearer authentication challenge",
                           provider=provider, operation=operation, reason_code="CHALLENGE_UNEXPECTED",
                           http_status=http_status, auth_stage="registry_challenge",
                           repository_identity=repository_identity)
        attributes = dict(re.findall(r'([A-Za-z][A-Za-z0-9_-]*)="([^"]*)"', value[len("Bearer "):]))
        if attributes.get("realm") != realm or attributes.get("service") != service:
            raise _failure(f"{host} returned an unexpected token-service challenge", provider=provider,
                           operation=operation, reason_code="CHALLENGE_UNEXPECTED", http_status=http_status,
                           auth_stage="registry_challenge", repository_identity=repository_identity)

    @staticmethod
    def _ghcr_error_code(response: Response) -> str | None:
        return _registry_error_code(response)

    def _ghcr_context(self, token: str, actor: str, repository: str, repository_id: str,
                      *, credential_kind: str = "owner_user_token",
                      inventory_token: str | None = None) -> tuple[str, str, str, bool]:
        account_type, owner_login, _owner_id = self._github_identity(token, repository, repository_id)
        inventory_credential = inventory_token
        inventory_kind = "owner_user_token" if inventory_token else credential_kind
        if not inventory_credential and credential_kind != "actions_github_token":
            # For local owner rehearsals, reuse the authenticated owner token.
            # Hosted GITHUB_TOKEN is never treated as an owner inventory token.
            inventory_credential = token
        package_class = (self._github_package_inventory(
            inventory_credential, account_type=account_type, credential_kind=inventory_kind
        ) if inventory_credential else REPOSITORY_UNKNOWN)
        challenge = self.http.request("https://ghcr.io/v2/", allowed_host="ghcr.io",
                                      provider="ghcr", operation="registry_auth_challenge",
                                      auth_stage="registry_challenge", repository_identity="VERIFIED_SOURCE_REPOSITORY")
        if challenge.status != 401:
            reason = "CHALLENGE_UNEXPECTED" if challenge.status < 500 else _reason_for_status(challenge.status)
            raise _http_failure(challenge, provider="ghcr", operation="registry_auth_challenge",
                                auth_stage="registry_challenge", repository_identity="VERIFIED_SOURCE_REPOSITORY",
                                reason_code=reason, message="GHCR did not return the expected registry auth challenge")
        self._bearer_challenge(challenge.headers.get("WWW-Authenticate"), host="GHCR",
                               realm="https://ghcr.io/token", service="ghcr.io", provider="ghcr",
                               operation="registry_auth_challenge", http_status=challenge.status,
                               repository_identity="VERIFIED_SOURCE_REPOSITORY")
        # Preflight is strictly read-only. Uploads use the separate Docker
        # login configured with the workflow's packages:write GITHUB_TOKEN.
        scope = f"repository:{repository.lower()}:pull"
        token_url = "https://ghcr.io/token?" + urllib.parse.urlencode({"service": "ghcr.io", "scope": scope})
        # The owner inventory credential is read-only and is never used for
        # GHCR registry authentication or publication. Registry access always
        # uses the caller's normal credential (GITHUB_TOKEN in Actions).
        token_actor = owner_login if credential_kind == "owner_user_token" else actor
        credential_request = self.http.request(token_url, allowed_host="ghcr.io", basic_auth=(token_actor, token),
                                               provider="ghcr", operation="registry_token_exchange",
                                               auth_stage="registry_token_exchange", repository_identity="VERIFIED_SOURCE_REPOSITORY")
        if credential_request.status != 200:
            raise _http_failure(credential_request, provider="ghcr", operation="registry_token_exchange",
                                auth_stage="registry_token_exchange", repository_identity="VERIFIED_SOURCE_REPOSITORY",
                                token_exchange=True, message="GHCR token exchange failed")
        token_data = _json(credential_request, "GHCR token exchange", provider="ghcr",
                           operation="registry_token_exchange", auth_stage="registry_token_exchange",
                           repository_identity="VERIFIED_SOURCE_REPOSITORY")
        bearer = (token_data.get("token") or token_data.get("access_token")) if isinstance(token_data, dict) else None
        if not isinstance(bearer, str) or not bearer:
            raise _failure("GHCR token exchange omitted its bearer token", provider="ghcr",
                           operation="registry_token_exchange", reason_code="TOKEN_EXCHANGE_FAILED",
                           http_status=credential_request.status, auth_stage="registry_token_exchange",
                           repository_identity="VERIFIED")
        tags_url = f"https://ghcr.io/v2/{repository.lower()}/tags/list?n=1"
        tags_response = self.http.request(tags_url, allowed_host="ghcr.io", headers={"Authorization": f"Bearer {bearer}"},
                                          provider="ghcr", operation="registry_repository_access",
                                          auth_stage="registry_repository_access", repository_identity="VERIFIED_SOURCE_REPOSITORY")
        if tags_response.status == 200:
            tags_data = _json(tags_response, "GHCR repository access check", provider="ghcr",
                              operation="registry_repository_access", auth_stage="registry_repository_access",
                              repository_identity="VERIFIED_SOURCE_REPOSITORY")
            if (not isinstance(tags_data, dict)
                    or not isinstance(tags_data.get("name"), str)
                    or tags_data["name"].lower() != repository.lower()
                    or not isinstance(tags_data.get("tags"), list)):
                raise _failure("GHCR repository access response has an inconsistent identity", provider="ghcr",
                               operation="registry_repository_access", reason_code="REPOSITORY_IDENTITY_UNVERIFIED",
                               http_status=tags_response.status, auth_stage="registry_repository_access",
                               repository_identity="FAILED")
            if package_class == VERIFIED_ABSENT_PACKAGE:
                raise _failure("GitHub package inventory says absent but GHCR registry access says present",
                               provider="ghcr", operation="registry_repository_access",
                               reason_code="REPOSITORY_IDENTITY_UNVERIFIED", http_status=tags_response.status,
                               auth_stage="registry_repository_access", repository_identity="FAILED")
            return bearer, repository.lower(), EXISTING_REPOSITORY, True
        error_code = self._ghcr_error_code(tags_response) if tags_response.status == 404 else None
        if tags_response.status == 404 and error_code == "NAME_UNKNOWN" and package_class == VERIFIED_ABSENT_PACKAGE:
            # First publication is allowed only with an authenticated,
            # exact personal-user package inventory and matching principal.
            return bearer, repository.lower(), VERIFIED_ABSENT_PACKAGE, False
        if (tags_response.status == 404 and error_code == "NAME_UNKNOWN"
                and credential_kind == "actions_github_token"):
            raise _failure("repository-scoped GITHUB_TOKEN cannot prove absence in the personal package namespace",
                           provider="ghcr", operation="github_package_inventory",
                           reason_code="TOKEN_SCOPE_INSUFFICIENT", http_status=tags_response.status,
                           registry_error_code=error_code, auth_stage="github_api",
                           repository_identity="VERIFIED_SOURCE_REPOSITORY",
                           manifest_result="NOT_ATTEMPTED")
        reason = "TOKEN_SCOPE_INSUFFICIENT" if tags_response.status == 403 else (
            "REPOSITORY_IDENTITY_UNVERIFIED" if tags_response.status == 404 else _reason_for_status(
                tags_response.status, auth_stage="registry_repository_access"))
        raise _http_failure(tags_response, provider="ghcr", operation="registry_repository_access",
                            auth_stage="registry_repository_access",
                            repository_identity="FAILED" if tags_response.status == 404 else "VERIFIED_SOURCE_REPOSITORY",
                            reason_code=reason, message="GHCR authenticated repository access was not established")

    def _ghcr_probe(self, bearer: str, repository: str, package_class: str, repository_access: bool, tag: str,
                    *, expected_config_digest: str | None = None,
                    expected_manifest_digest: str | None = None) -> tuple[str, dict[str, Any]]:
        if not repository_access and package_class == VERIFIED_ABSENT_PACKAGE:
            return ABSENT, {**_diagnostic(provider="ghcr", operation=None,
                                       reason_code="REPOSITORY_ABSENT_FIRST_PUBLICATION", http_status=404,
                                       registry_error_code="NAME_UNKNOWN", auth_stage="repository_access",
                                       repository_identity="VERIFIED_SOURCE_REPOSITORY", manifest_result="NOT_QUERIED"),
                            "repository_classification": VERIFIED_ABSENT_PACKAGE}
        if not repository_access:
            return UNKNOWN, {**_diagnostic(provider="ghcr", operation="registry_repository_access",
                                        reason_code="REPOSITORY_IDENTITY_UNVERIFIED", auth_stage="repository_access",
                                        repository_identity="FAILED"),
                            "repository_classification": package_class}
        auth = {"Authorization": f"Bearer {bearer}", "Accept": ", ".join(MANIFEST_TYPES)}
        path = f"https://ghcr.io/v2/{repository}/manifests/{urllib.parse.quote(tag, safe='._-')}"
        response = self.http.request(path, allowed_host="ghcr.io", headers=auth,
                                     provider="ghcr", operation="manifest_query", auth_stage="manifest_query",
                                     repository_identity="VERIFIED_REGISTRY_REPOSITORY")
        if response.status == 200:
            media_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip()
            if media_type not in MANIFEST_TYPES:
                raise _failure("GHCR returned an unsupported manifest media type", provider="ghcr",
                               operation="manifest_query", reason_code="MANIFEST_RESPONSE_UNEXPECTED",
                               http_status=response.status, auth_stage="manifest_query",
                               repository_identity="VERIFIED_REGISTRY_REPOSITORY", manifest_result="FAILED")
            body = _json(response, "GHCR manifest", provider="ghcr", operation="manifest_query",
                         auth_stage="manifest_query", repository_identity="VERIFIED_REGISTRY_REPOSITORY", manifest_result="FAILED")
            if not isinstance(body, dict) or body.get("schemaVersion") != 2:
                raise _failure("GHCR returned an invalid manifest", provider="ghcr",
                               operation="manifest_query", reason_code="RESPONSE_SCHEMA_INVALID",
                               http_status=response.status, auth_stage="manifest_query",
                               repository_identity="VERIFIED_REGISTRY_REPOSITORY", manifest_result="FAILED")
            body_type = body.get("mediaType")
            if body_type != media_type:
                raise _failure("GHCR manifest header and body media types disagree", provider="ghcr",
                               operation="manifest_query", reason_code="MANIFEST_RESPONSE_UNEXPECTED",
                               http_status=response.status, auth_stage="manifest_query",
                               repository_identity="VERIFIED_REGISTRY_REPOSITORY", manifest_result="FAILED")
            published_identity = _verify_published_manifest(
                response, body, provider="ghcr", expected_config_digest=expected_config_digest,
                expected_manifest_digest=expected_manifest_digest,
            )
            return EXISTS, {**_diagnostic(provider="ghcr", operation=None, reason_code="MANIFEST_EXISTS",
                                       http_status=response.status, auth_stage="manifest_query",
                                       repository_identity="VERIFIED_REGISTRY_REPOSITORY", manifest_result="VERIFIED_EXISTS"),
                            "repository_classification": EXISTING_REPOSITORY, **published_identity}
        if response.status != 404:
            raise _http_failure(response, provider="ghcr", operation="manifest_query", auth_stage="manifest_query",
                                repository_identity="VERIFIED_REGISTRY_REPOSITORY", manifest_result="FAILED")
        code = self._ghcr_error_code(response)
        if code == "MANIFEST_UNKNOWN" and repository_access:
            return ABSENT, {**_diagnostic(provider="ghcr", operation=None, reason_code="MANIFEST_ABSENT",
                                       http_status=response.status, registry_error_code=code,
                                       auth_stage="manifest_query", repository_identity="VERIFIED_REGISTRY_REPOSITORY",
                                       manifest_result="VERIFIED_ABSENT"),
                            "repository_classification": EXISTING_REPOSITORY}
        if code == "NAME_UNKNOWN":
            reason = "REPOSITORY_IDENTITY_UNVERIFIED"
        elif code in {"DENIED", "UNAUTHORIZED"}:
            reason = "AUTHORIZATION_FAILED"
        else:
            reason = "RESPONSE_SCHEMA_INVALID" if code is None else "MANIFEST_RESPONSE_UNEXPECTED"
        raise _http_failure(response, provider="ghcr", operation="manifest_query", auth_stage="manifest_query",
                            repository_identity="FAILED" if code == "NAME_UNKNOWN" else "VERIFIED_REGISTRY_REPOSITORY",
                            manifest_result="FAILED", reason_code=reason,
                            message="GHCR manifest absence could not be distinguished from repository/access failure")

    def _dockerhub_tag_inventory(self, token: str) -> set[str]:
        path = f"/v2/namespaces/{DOCKERHUB_NAMESPACE}/repositories/{DOCKERHUB_REPOSITORY}/tags"
        url = f"https://hub.docker.com{path}?page=1&page_size=100"
        visited: set[str] = set()
        names: set[str] = set()
        expected_count: int | None = None
        expected_page = 1
        for _ in range(MAX_GITHUB_PAGES):
            if url in visited:
                raise _failure("Docker Hub tag inventory pagination repeated a page", provider="dockerhub",
                               operation="hub_tag_inventory", reason_code="RESPONSE_SCHEMA_INVALID",
                               auth_stage="hub_management_api", repository_identity="VERIFIED_MANAGEMENT_API_REPOSITORY")
            visited.add(url)
            response = self.http.request(url, allowed_host="hub.docker.com", headers={
                "Authorization": f"Bearer {token}", "Accept": "application/json",
            }, provider="dockerhub", operation="hub_tag_inventory", auth_stage="hub_management_api",
                repository_identity="VERIFIED_MANAGEMENT_API_REPOSITORY")
            if response.status != 200:
                raise _http_failure(response, provider="dockerhub", operation="hub_tag_inventory",
                                    auth_stage="hub_management_api",
                                    repository_identity="VERIFIED_MANAGEMENT_API_REPOSITORY")
            data = _json(response, "Docker Hub tag inventory", provider="dockerhub",
                         operation="hub_tag_inventory", auth_stage="hub_management_api",
                         repository_identity="VERIFIED_MANAGEMENT_API_REPOSITORY")
            if (not isinstance(data, dict) or isinstance(data.get("count"), bool)
                    or not isinstance(data.get("count"), int) or data["count"] < 0
                    or not isinstance(data.get("results"), list)
                    or any(not isinstance(item, dict) or not isinstance(item.get("name"), str)
                           or not item["name"] for item in data["results"])):
                raise _failure("Docker Hub tag inventory has an unexpected shape", provider="dockerhub",
                               operation="hub_tag_inventory", reason_code="RESPONSE_SCHEMA_INVALID",
                               http_status=response.status, auth_stage="hub_management_api",
                               repository_identity="VERIFIED_MANAGEMENT_API_REPOSITORY")
            if expected_count is None:
                expected_count = data["count"]
                if expected_count > MAX_GITHUB_PAGES * 100:
                    raise _failure("Docker Hub tag inventory exceeded the pagination limit", provider="dockerhub",
                                   operation="hub_tag_inventory", reason_code="RESPONSE_SCHEMA_INVALID",
                                   http_status=response.status, auth_stage="hub_management_api",
                                   repository_identity="VERIFIED_MANAGEMENT_API_REPOSITORY")
            elif data["count"] != expected_count:
                raise _failure("Docker Hub tag inventory count changed during pagination", provider="dockerhub",
                               operation="hub_tag_inventory", reason_code="RESPONSE_SCHEMA_INVALID",
                               http_status=response.status, auth_stage="hub_management_api",
                               repository_identity="VERIFIED_MANAGEMENT_API_REPOSITORY")
            page_names = [item["name"] for item in data["results"]]
            if len(set(page_names)) != len(page_names) or names.intersection(page_names):
                raise _failure("Docker Hub tag inventory contains duplicate tags", provider="dockerhub",
                               operation="hub_tag_inventory", reason_code="RESPONSE_SCHEMA_INVALID",
                               http_status=response.status, auth_stage="hub_management_api",
                               repository_identity="VERIFIED_MANAGEMENT_API_REPOSITORY")
            names.update(page_names)
            next_raw = data.get("next")
            if next_raw is None:
                if len(names) != expected_count:
                    raise _failure("Docker Hub tag inventory is incomplete", provider="dockerhub",
                                   operation="hub_tag_inventory", reason_code="RESPONSE_SCHEMA_INVALID",
                                   http_status=response.status, auth_stage="hub_management_api",
                                   repository_identity="VERIFIED_MANAGEMENT_API_REPOSITORY")
                return names
            try:
                next_url = _hub_next(next_raw, expected_path=path)
                parsed = urllib.parse.urlsplit(next_url or "")
                query = urllib.parse.parse_qs(parsed.query, strict_parsing=True)
                page = int(query["page"][0])
                if page != expected_page + 1 or int(query["page_size"][0]) != 100:
                    raise PreflightError("Docker Hub tag inventory pagination is not sequential")
            except (PreflightError, KeyError, ValueError):
                raise _failure("Docker Hub tag inventory pagination was invalid", provider="dockerhub",
                               operation="hub_tag_inventory", reason_code="RESPONSE_SCHEMA_INVALID",
                               http_status=response.status, auth_stage="hub_management_api",
                               repository_identity="VERIFIED_MANAGEMENT_API_REPOSITORY") from None
            expected_page = page
            url = next_url
        raise _failure("Docker Hub tag inventory exceeded the pagination limit", provider="dockerhub",
                       operation="hub_tag_inventory", reason_code="RESPONSE_SCHEMA_INVALID",
                       auth_stage="hub_management_api", repository_identity="VERIFIED_MANAGEMENT_API_REPOSITORY")

    def _dockerhub_registry_tags(self, token: str) -> set[str]:
        path = f"/v2/{DOCKERHUB_IMAGE}/tags/list"
        url = f"https://registry-1.docker.io{path}?n=100"
        visited: set[str] = set()
        names: set[str] = set()
        for _ in range(MAX_GITHUB_PAGES):
            if url in visited:
                raise _failure("Docker Hub registry tag listing repeated a page", provider="dockerhub",
                               operation="registry_repository_access", reason_code="RESPONSE_SCHEMA_INVALID",
                               auth_stage="registry_repository_access", repository_identity="VERIFIED_MANAGEMENT_API_REPOSITORY")
            visited.add(url)
            response = self.http.request(url, allowed_host="registry-1.docker.io", headers={
                "Authorization": f"Bearer {token}", "Accept": "application/json",
            }, provider="dockerhub", operation="registry_repository_access",
                auth_stage="registry_repository_access", repository_identity="VERIFIED_MANAGEMENT_API_REPOSITORY")
            if response.status != 200:
                if response.status == 404 and _registry_error_code(response) == "NAME_UNKNOWN":
                    return set()
                reason = "TOKEN_SCOPE_INSUFFICIENT" if response.status in {401, 403} else None
                raise _http_failure(response, provider="dockerhub", operation="registry_repository_access",
                                    auth_stage="registry_repository_access",
                                    repository_identity="VERIFIED_MANAGEMENT_API_REPOSITORY",
                                    reason_code=reason,
                                    message="Docker Hub registry tag listing could not be verified")
            data = _json(response, "Docker Hub registry tag listing", provider="dockerhub",
                         operation="registry_repository_access", auth_stage="registry_repository_access",
                         repository_identity="VERIFIED_REGISTRY_REPOSITORY")
            if (not isinstance(data, dict) or str(data.get("name", "")).lower() != DOCKERHUB_IMAGE
                    or not isinstance(data.get("tags"), list)
                    or any(not isinstance(name, str) or not name for name in data["tags"])):
                raise _failure("Docker Hub registry tag listing has an inconsistent identity", provider="dockerhub",
                               operation="registry_repository_access", reason_code="REPOSITORY_IDENTITY_UNVERIFIED",
                               http_status=response.status, auth_stage="registry_repository_access",
                               repository_identity="FAILED")
            page_names = data["tags"]
            if len(set(page_names)) != len(page_names) or names.intersection(page_names):
                raise _failure("Docker Hub registry tag listing contains duplicate tags", provider="dockerhub",
                               operation="registry_repository_access", reason_code="RESPONSE_SCHEMA_INVALID",
                               http_status=response.status, auth_stage="registry_repository_access",
                               repository_identity="FAILED")
            names.update(page_names)
            link = response.headers.get("Link")
            if not link:
                return names
            match = re.fullmatch(r"\s*<([^>]+)>\s*;\s*rel=\"next\"\s*", link)
            if not match:
                raise _failure("Docker Hub registry tag pagination was unexpected", provider="dockerhub",
                               operation="registry_repository_access", reason_code="RESPONSE_SCHEMA_INVALID",
                               http_status=response.status, auth_stage="registry_repository_access",
                               repository_identity="FAILED")
            candidate = urllib.parse.urljoin(url, match.group(1))
            parsed = urllib.parse.urlsplit(candidate)
            expected_path = path
            query = urllib.parse.parse_qs(parsed.query, strict_parsing=True)
            if (parsed.scheme != "https" or parsed.hostname != "registry-1.docker.io"
                    or parsed.port not in (None, 443) or parsed.path != expected_path
                    or parsed.username or parsed.password or parsed.fragment
                    or set(query) - {"n", "last"} or query.get("n") != ["100"]
                    or len(query.get("last", [])) > 1):
                raise _failure("Docker Hub registry pagination left the expected endpoint", provider="dockerhub",
                               operation="registry_repository_access", reason_code="UNEXPECTED_REDIRECT",
                               http_status=response.status, auth_stage="registry_repository_access",
                               repository_identity="FAILED")
            url = candidate
        raise _failure("Docker Hub registry tag listing exceeded the pagination limit", provider="dockerhub",
                       operation="registry_repository_access", reason_code="RESPONSE_SCHEMA_INVALID",
                       auth_stage="registry_repository_access", repository_identity="FAILED")

    def _dockerhub_context(self, username: str, password: str,
                           candidate_tags: list[str] | None = None) -> tuple[str, str, str, frozenset[str]]:
        body = json.dumps({"identifier": username, "secret": password}).encode("utf-8")
        response = self.http.request("https://hub.docker.com/v2/auth/token", allowed_host="hub.docker.com",
                                     method="POST", data=body,
                                     headers={"Content-Type": "application/json", "Accept": "application/json"},
                                     provider="dockerhub", operation="hub_management_token_exchange",
                                     auth_stage="hub_management_api")
        if response.status != 200:
            raise _http_failure(response, provider="dockerhub", operation="hub_management_token_exchange",
                                auth_stage="hub_management_api", token_exchange=True,
                                message="Docker Hub management API token exchange failed")
        token_data = _json(response, "Docker Hub token exchange", provider="dockerhub",
                           operation="hub_management_token_exchange", auth_stage="hub_management_api")
        token = token_data.get("access_token") if isinstance(token_data, dict) else None
        if not isinstance(token, str) or not token:
            raise _failure("Docker Hub management API token response omitted its access token",
                           provider="dockerhub", operation="hub_management_token_exchange",
                           reason_code="TOKEN_EXCHANGE_FAILED", http_status=response.status,
                           auth_stage="hub_management_api")
        repository_url = "https://hub.docker.com/v2/namespaces/chad38/repositories/cloudattack-community/"
        repo_response = self.http.request(repository_url, allowed_host="hub.docker.com",
                                          headers={"Authorization": f"Bearer {token}"},
                                          provider="dockerhub", operation="hub_repository_identity",
                                          auth_stage="hub_management_api")
        if repo_response.status != 200:
            reason = "REPOSITORY_IDENTITY_UNVERIFIED" if repo_response.status == 404 else _reason_for_status(repo_response.status, auth_stage="hub_management_api")
            raise _http_failure(repo_response, provider="dockerhub", operation="hub_repository_identity",
                                auth_stage="hub_management_api", reason_code=reason,
                                message="Docker Hub repository identity could not be verified")
        repo_data = _json(repo_response, "Docker Hub repository identity", provider="dockerhub",
                          operation="hub_repository_identity", auth_stage="hub_management_api")
        if not isinstance(repo_data, dict) or str(repo_data.get("namespace", "")).lower() != DOCKERHUB_NAMESPACE or str(repo_data.get("name", "")).lower() != DOCKERHUB_REPOSITORY:
            raise _failure("Docker Hub repository identity response is inconsistent", provider="dockerhub",
                           operation="hub_repository_identity", reason_code="REPOSITORY_IDENTITY_UNVERIFIED",
                           http_status=repo_response.status, auth_stage="hub_management_api",
                           repository_identity="FAILED")
        permissions = repo_data.get("permissions")
        immutable = repo_data.get("immutable_tags_settings")
        rules = immutable.get("rules") if isinstance(immutable, dict) else None
        targets = candidate_tags or ["v1.1.2-amd64", "v1.1.2-arm64", "v1.1.2"]
        if (not isinstance(permissions, dict) or permissions.get("read") is not True
                or permissions.get("write") is not True):
            raise _failure("Docker Hub management API did not verify repository read and write permissions",
                           provider="dockerhub", operation="hub_repository_identity",
                           reason_code="AUTHORIZATION_FAILED", http_status=repo_response.status,
                           auth_stage="hub_management_api", repository_identity="FAILED")
        if repo_data.get("is_private") is not False:
            raise _failure("Docker Hub repository visibility is not verified as public",
                           provider="dockerhub", operation="hub_repository_identity",
                           reason_code="REPOSITORY_IDENTITY_UNVERIFIED", http_status=repo_response.status,
                           auth_stage="hub_management_api", repository_identity="FAILED")
        if not isinstance(immutable, dict) or immutable.get("enabled") is not True or not isinstance(rules, list) or not rules:
            raise _failure("Docker Hub immutable version-tag policy could not be verified",
                           provider="dockerhub", operation="hub_repository_identity",
                           reason_code="REPOSITORY_IDENTITY_UNVERIFIED", http_status=repo_response.status,
                           auth_stage="hub_management_api", repository_identity="FAILED")
        try:
            if any(not isinstance(rule, str) or not rule or len(rule) > 256 for rule in rules):
                raise ValueError
            compiled_rules = [re.compile(rule) for rule in rules]
        except re.error:
            compiled_rules = []
        except ValueError:
            compiled_rules = []
        if not compiled_rules or any(not any(rule.fullmatch(tag) for rule in compiled_rules) for tag in targets):
            raise _failure("Docker Hub immutable rules do not cover every requested version tag",
                           provider="dockerhub", operation="hub_repository_identity",
                           reason_code="REPOSITORY_IDENTITY_UNVERIFIED", http_status=repo_response.status,
                           auth_stage="hub_management_api", repository_identity="FAILED")
        management_tags = self._dockerhub_tag_inventory(token)
        registry_challenge = self.http.request("https://registry-1.docker.io/v2/", allowed_host="registry-1.docker.io",
                                               provider="dockerhub", operation="registry_auth_challenge",
                                               auth_stage="registry_challenge", repository_identity="VERIFIED_MANAGEMENT_API_REPOSITORY")
        if registry_challenge.status != 401:
            reason = "CHALLENGE_UNEXPECTED" if registry_challenge.status < 500 else _reason_for_status(registry_challenge.status)
            raise _http_failure(registry_challenge, provider="dockerhub", operation="registry_auth_challenge",
                                auth_stage="registry_challenge", repository_identity="VERIFIED_MANAGEMENT_API_REPOSITORY",
                                reason_code=reason, message="Docker Hub did not return the expected registry auth challenge")
        self._bearer_challenge(registry_challenge.headers.get("WWW-Authenticate"), host="Docker Hub",
                               realm="https://auth.docker.io/token", service="registry.docker.io",
                               provider="dockerhub", operation="registry_auth_challenge",
                               http_status=registry_challenge.status, repository_identity="VERIFIED_MANAGEMENT_API_REPOSITORY")
        scope = f"repository:{DOCKERHUB_IMAGE}:pull"
        token_url = "https://auth.docker.io/token?" + urllib.parse.urlencode({
            "service": "registry.docker.io", "scope": scope,
        })
        token_response = self.http.request(token_url, allowed_host="auth.docker.io", basic_auth=(username, password),
                                           provider="dockerhub", operation="registry_token_exchange",
                                           auth_stage="registry_token_exchange", repository_identity="VERIFIED_MANAGEMENT_API_REPOSITORY")
        if token_response.status != 200:
            raise _http_failure(token_response, provider="dockerhub", operation="registry_token_exchange",
                                auth_stage="registry_token_exchange", repository_identity="VERIFIED_MANAGEMENT_API_REPOSITORY",
                                token_exchange=True, message="Docker Hub registry token exchange failed")
        registry_data = _json(token_response, "Docker Hub registry token exchange", provider="dockerhub",
                              operation="registry_token_exchange", auth_stage="registry_token_exchange",
                              repository_identity="VERIFIED_MANAGEMENT_API_REPOSITORY")
        registry_token = (registry_data.get("token") or registry_data.get("access_token")) if isinstance(registry_data, dict) else None
        if not isinstance(registry_token, str) or not registry_token:
            raise _failure("Docker Hub registry token response omitted its bearer token", provider="dockerhub",
                           operation="registry_token_exchange", reason_code="TOKEN_EXCHANGE_FAILED",
                           http_status=token_response.status, auth_stage="registry_token_exchange",
                           repository_identity="VERIFIED_MANAGEMENT_API_REPOSITORY")
        # The registry helper maps only its typed NAME_UNKNOWN response to an
        # empty set. It is accepted only when this complete management
        # inventory independently agrees that no tags exist.
        registry_tags = self._dockerhub_registry_tags(registry_token)
        if registry_tags != management_tags:
            raise _failure("Docker Hub management and distribution tag inventories conflict",
                           provider="dockerhub", operation="registry_repository_access",
                           reason_code="REPOSITORY_IDENTITY_UNVERIFIED",
                           auth_stage="registry_repository_access", repository_identity="FAILED")
        classification = EXISTING_REPOSITORY if management_tags else VERIFIED_EMPTY_REPOSITORY
        return registry_token, DOCKERHUB_IMAGE, classification, frozenset(management_tags)

    def _dockerhub_probe(self, token: str, tag: str, repository_class: str = REPOSITORY_UNKNOWN,
                         management_tags: frozenset[str] = frozenset(), *,
                         expected_config_digest: str | None = None,
                         expected_manifest_digest: str | None = None) -> tuple[str, dict[str, Any]]:
        url = f"https://registry-1.docker.io/v2/{DOCKERHUB_IMAGE}/manifests/{urllib.parse.quote(tag, safe='._-')}"
        response = self.http.request(url, allowed_host="registry-1.docker.io", headers={
            "Authorization": f"Bearer {token}", "Accept": ", ".join(MANIFEST_TYPES),
        }, provider="dockerhub", operation="manifest_query", auth_stage="manifest_query",
            repository_identity="VERIFIED_REGISTRY_REPOSITORY")
        if response.status == 200:
            media_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip()
            if media_type not in MANIFEST_TYPES:
                raise _failure("Docker Hub returned an unsupported manifest media type", provider="dockerhub",
                               operation="manifest_query", reason_code="MANIFEST_RESPONSE_UNEXPECTED",
                               http_status=response.status, auth_stage="manifest_query",
                               repository_identity="VERIFIED_REGISTRY_REPOSITORY", manifest_result="FAILED")
            data = _json(response, "Docker Hub manifest", provider="dockerhub", operation="manifest_query",
                         auth_stage="manifest_query", repository_identity="VERIFIED_REGISTRY_REPOSITORY", manifest_result="FAILED")
            if not isinstance(data, dict) or data.get("schemaVersion") != 2 or data.get("mediaType") != media_type:
                raise _failure("Docker Hub returned an invalid manifest", provider="dockerhub",
                               operation="manifest_query", reason_code="MANIFEST_RESPONSE_UNEXPECTED",
                               http_status=response.status, auth_stage="manifest_query",
                               repository_identity="VERIFIED_REGISTRY_REPOSITORY", manifest_result="FAILED")
            published_identity = _verify_published_manifest(
                response, data, provider="dockerhub", expected_config_digest=expected_config_digest,
                expected_manifest_digest=expected_manifest_digest,
            )
            if repository_class == REPOSITORY_UNKNOWN or tag not in management_tags:
                raise _failure("Docker Hub manifest exists but is not present in the complete management inventory",
                               provider="dockerhub", operation="manifest_query",
                               reason_code="REPOSITORY_IDENTITY_UNVERIFIED", http_status=response.status,
                               auth_stage="manifest_query", repository_identity="FAILED",
                               manifest_result="FAILED")
            return EXISTS, {**_diagnostic(provider="dockerhub", operation=None, reason_code="MANIFEST_EXISTS",
                                       http_status=response.status, auth_stage="manifest_query",
                                       repository_identity="VERIFIED_REGISTRY_REPOSITORY", manifest_result="VERIFIED_EXISTS"),
                            "repository_classification": repository_class, **published_identity}
        if response.status == 404:
            code = _registry_error_code(response)
            if code == "MANIFEST_UNKNOWN" and repository_class in {EXISTING_REPOSITORY, VERIFIED_EMPTY_REPOSITORY}:
                if tag in management_tags:
                    raise _failure("Docker Hub management inventory lists a tag whose manifest is absent",
                                   provider="dockerhub", operation="manifest_query",
                                   reason_code="REPOSITORY_IDENTITY_UNVERIFIED", http_status=response.status,
                                   registry_error_code=code, auth_stage="manifest_query",
                                   repository_identity="FAILED", manifest_result="FAILED")
                return ABSENT, {**_diagnostic(provider="dockerhub", operation=None, reason_code="MANIFEST_ABSENT",
                                           http_status=response.status, registry_error_code=code,
                                           auth_stage="manifest_query", repository_identity="VERIFIED_REGISTRY_REPOSITORY",
                                           manifest_result="VERIFIED_ABSENT"),
                                "repository_classification": repository_class}
            if code == "NAME_UNKNOWN" and repository_class == VERIFIED_EMPTY_REPOSITORY and not management_tags:
                return ABSENT, {**_diagnostic(provider="dockerhub", operation=None, reason_code="MANIFEST_ABSENT",
                                           http_status=response.status, registry_error_code=code,
                                           auth_stage="manifest_query", repository_identity="VERIFIED_MANAGEMENT_API_REPOSITORY",
                                           manifest_result="VERIFIED_ABSENT"),
                                "repository_classification": repository_class}
            if code in {"NAME_UNKNOWN", "MANIFEST_UNKNOWN", None}:
                reason = "REPOSITORY_IDENTITY_UNVERIFIED"
            elif code in {"DENIED", "UNAUTHORIZED"}:
                reason = "AUTHORIZATION_FAILED"
            else:
                reason = "MANIFEST_RESPONSE_UNEXPECTED"
            raise _http_failure(response, provider="dockerhub", operation="manifest_query",
                                auth_stage="manifest_query", repository_identity="FAILED" if code != "MANIFEST_UNKNOWN" else "VERIFIED_REGISTRY_REPOSITORY",
                                manifest_result="FAILED", reason_code=reason,
                                message="Docker Hub manifest absence could not be distinguished from repository/access failure")
        raise _http_failure(response, provider="dockerhub", operation="manifest_query", auth_stage="manifest_query",
                            repository_identity="VERIFIED_REGISTRY_REPOSITORY", manifest_result="FAILED")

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
                  dockerhub_username: str, dockerhub_token: str,
                  ghcr_inventory_token: str = "", registry: str = "all",
                  expected_config_digest: str | None = None,
                  expected_manifest_digest: str | None = None) -> list[dict[str, Any]]:
        if registry not in {"all", "ghcr", "dockerhub"}:
            raise PreflightError("registry selector must be all, ghcr, or dockerhub")
        tags = self._tags(tag, tag_set, architecture)
        credential_kind = "actions_github_token" if os.environ.get("GITHUB_ACTIONS", "").lower() == "true" else "owner_user_token"
        if registry in {"all", "ghcr"} and github_token and actor:
            try:
                ghcr_context = self._ghcr_context(github_token, actor, repository, repository_id,
                                                  credential_kind=credential_kind,
                                                  inventory_token=ghcr_inventory_token or None)
                ghcr_error = None
            except PreflightError as error:
                ghcr_context, ghcr_error = None, error
            except Exception:
                ghcr_context = None
                ghcr_error = _failure("unexpected internal error during GHCR preflight", provider="ghcr",
                                      operation="preflight", reason_code="INTERNAL_ERROR",
                                      auth_stage="unknown")
        else:
            ghcr_context = None
            ghcr_error = (_failure("required GitHub credentials are unavailable", provider="ghcr",
                                   operation="credential_validation", reason_code="AUTHENTICATION_FAILED",
                                   auth_stage="github_cli_or_actions_token")
                          if registry in {"all", "ghcr"} else None)
        if registry in {"all", "dockerhub"} and dockerhub_token and dockerhub_username:
            try:
                dockerhub_context = self._dockerhub_context(dockerhub_username, dockerhub_token, tags)
                dockerhub_error = None
            except PreflightError as error:
                dockerhub_context, dockerhub_error = None, error
            except Exception:
                dockerhub_context = None
                dockerhub_error = _failure("unexpected internal error during Docker Hub preflight",
                                           provider="dockerhub", operation="preflight",
                                           reason_code="INTERNAL_ERROR", auth_stage="unknown")
        else:
            dockerhub_context = None
            dockerhub_error = (_failure("required Docker Hub credentials are unavailable", provider="dockerhub",
                                        operation="credential_validation", reason_code="AUTHENTICATION_FAILED",
                                        auth_stage="hub_management_api")
                               if registry in {"all", "dockerhub"} else None)
        results = []
        for provider, registry_url, context, context_error, probe in (
            ("ghcr", f"ghcr.io/{REPOSITORY}", ghcr_context, ghcr_error,
             lambda ctx, image_tag: self._ghcr_probe(
                 ctx[0], ctx[1], ctx[2], ctx[3], image_tag,
                 expected_config_digest=expected_config_digest,
                 expected_manifest_digest=expected_manifest_digest,
             )),
            ("dockerhub", f"docker.io/{DOCKERHUB_NAMESPACE}/{DOCKERHUB_REPOSITORY}", dockerhub_context, dockerhub_error,
             lambda ctx, image_tag: self._dockerhub_probe(
                 ctx[0], image_tag, ctx[2], ctx[3], expected_config_digest=expected_config_digest,
                 expected_manifest_digest=expected_manifest_digest,
             )),
        ):
            if registry not in {"all", provider}:
                continue
            for image_tag in tags:
                if context is None:
                    state = UNKNOWN
                    diagnostic = self._context_diagnostic(context_error, provider)
                else:
                    try:
                        state, diagnostic = probe(context, image_tag)
                    except PreflightError as error:
                        state = UNKNOWN
                        diagnostic = self._context_diagnostic(error, provider)
                    except Exception:
                        state = UNKNOWN
                        diagnostic = _diagnostic(provider=provider, operation="preflight",
                                                 reason_code="INTERNAL_ERROR", auth_stage="unknown",
                                                 repository_identity="UNKNOWN", manifest_result="FAILED")
                classification = diagnostic.get("repository_classification", REPOSITORY_UNKNOWN)
                if context is not None and classification == REPOSITORY_UNKNOWN:
                    classification = context[2]
                results.append({"registry": registry_url, "tag": image_tag, "state": state,
                                "repository_classification": classification,
                                "diagnostic": diagnostic})
        return results

    @staticmethod
    def _context_diagnostic(error: PreflightError, provider: str) -> dict[str, Any]:
        """Return a provider-specific diagnostic, including for legacy errors."""
        diagnostic = dict(error.diagnostic)
        if diagnostic.get("provider") in {None, "", "unknown"}:
            diagnostic["provider"] = provider
        if not diagnostic.get("failed_operation"):
            diagnostic["failed_operation"] = "context_validation"
        return diagnostic


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-tag", required=True)
    parser.add_argument("--tag-set", choices=("all", "platform", "indexes"), default="all")
    parser.add_argument("--architecture", choices=("amd64", "arm64"))
    parser.add_argument("--registry", choices=("all", "ghcr", "dockerhub"), default="all")
    parser.add_argument("--require-existing", action="store_true",
                        help="verify a just-published reference instead of requiring it to be absent")
    parser.add_argument("--expected-config-digest")
    parser.add_argument("--expected-manifest-digest")
    parser.add_argument("--output", required=False)
    args = parser.parse_args()
    if args.require_existing and (not args.expected_config_digest or not args.expected_manifest_digest):
        parser.error("--require-existing needs --expected-config-digest and --expected-manifest-digest")
    try:
        results = RegistryPreflight().preflight(
            tag=args.release_tag, tag_set=args.tag_set, architecture=args.architecture,
            repository=os.environ.get("GITHUB_REPOSITORY", ""),
            repository_id=os.environ.get("GITHUB_REPOSITORY_ID", ""),
            actor=os.environ.get("GITHUB_ACTOR", ""),
            github_token=os.environ.get("GH_TOKEN", ""),
            ghcr_inventory_token=os.environ.get("GHCR_INVENTORY_TOKEN", ""),
            registry=args.registry,
            expected_config_digest=args.expected_config_digest,
            expected_manifest_digest=args.expected_manifest_digest,
            dockerhub_username=os.environ.get("DOCKERHUB_USERNAME", ""),
            dockerhub_token=os.environ.get("DOCKERHUB_TOKEN", ""),
        )
    except PreflightError as error:
        print(json.dumps({
            "schema_version": 1,
            "release_tag": args.release_tag,
            "results": [],
            "diagnostic": error.diagnostic,
        }, sort_keys=True, indent=2))
        raise SystemExit("registry preflight UNKNOWN: invalid invocation") from None
    summary = {"schema_version": 1, "release_tag": args.release_tag, "results": results}
    text = json.dumps(summary, sort_keys=True, indent=2) + "\n"
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="\n") as target:
            target.write(text)
    print(text, end="")
    required_state = EXISTS if args.require_existing else ABSENT
    if not results or any(item["state"] != required_state for item in results):
        expectation = "EXISTS with the expected qualified image digests" if args.require_existing else "CONFIRMED_ABSENT"
        raise SystemExit(f"registry preflight blocked: every destination must be {expectation}")


if __name__ == "__main__":
    main()
