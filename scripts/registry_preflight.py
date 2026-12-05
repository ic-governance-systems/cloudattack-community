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
REGISTRY_ERROR_CODES = {
    "BLOB_UNKNOWN", "BLOB_UPLOAD_INVALID", "BLOB_UPLOAD_UNKNOWN", "DIGEST_INVALID",
    "MANIFEST_BLOB_UNKNOWN", "MANIFEST_INVALID", "MANIFEST_UNKNOWN", "MANIFEST_UNVERIFIED",
    "NAME_INVALID", "NAME_UNKNOWN", "SIZE_INVALID", "UNAUTHORIZED", "DENIED",
    "UNSUPPORTED", "TOOMANYREQUESTS",
}
ABSENT = "CONFIRMED_ABSENT"
EXISTS = "EXISTS"
UNKNOWN = "UNKNOWN"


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


class RegistryPreflight:
    def __init__(self, http: HTTPClient | None = None):
        self.http = http or HTTPClient()

    def _github_identity(self, token: str, repository: str, repository_id: str) -> bool:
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
        if not isinstance(repo_data, dict) or str(repo_data.get("id")) != repository_id or not isinstance(full_name, str) or full_name.lower() != repository:
            raise _failure("GitHub repository identity response is inconsistent", provider="ghcr",
                           operation="github_repository_identity", reason_code="REPOSITORY_IDENTITY_UNVERIFIED",
                           http_status=response.status, auth_stage="github_api", repository_identity="FAILED")
        return True

    def _github_package_exists(self, token: str) -> bool:
        path = "/orgs/ic-governance-systems/packages"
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
                    if not isinstance(owner, dict) or str(owner.get("login", "")).lower() != "ic-governance-systems":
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
                return found
        raise _failure("GitHub package inventory exceeded the pagination limit", provider="ghcr",
                       operation="github_package_inventory", reason_code="RESPONSE_SCHEMA_INVALID",
                       auth_stage="github_api", repository_identity="VERIFIED_SOURCE_REPOSITORY")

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

    def _ghcr_context(self, token: str, actor: str, repository: str, repository_id: str) -> tuple[str, str, bool, bool]:
        self._github_identity(token, repository, repository_id)
        package_exists = self._github_package_exists(token)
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
        scope = f"repository:{repository.lower()}:pull,push"
        token_url = "https://ghcr.io/token?" + urllib.parse.urlencode({"service": "ghcr.io", "scope": scope})
        credential_request = self.http.request(token_url, allowed_host="ghcr.io", basic_auth=(actor, token),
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
            return bearer, repository.lower(), package_exists, True
        error_code = self._ghcr_error_code(tags_response) if tags_response.status == 404 else None
        if tags_response.status == 404 and error_code == "NAME_UNKNOWN" and not package_exists:
            # First package creation is safe only because the GitHub API
            # inventory completed successfully, the repository ID is exact,
            # the image path is that repository's slug, and this workflow's
            # publish job has packages:write.
            return bearer, repository.lower(), False, False
        reason = "TOKEN_SCOPE_INSUFFICIENT" if tags_response.status == 403 else (
            "REPOSITORY_IDENTITY_UNVERIFIED" if tags_response.status == 404 else _reason_for_status(
                tags_response.status, auth_stage="registry_repository_access"))
        raise _http_failure(tags_response, provider="ghcr", operation="registry_repository_access",
                            auth_stage="registry_repository_access",
                            repository_identity="FAILED" if tags_response.status == 404 else "VERIFIED_SOURCE_REPOSITORY",
                            reason_code=reason, message="GHCR authenticated repository access was not established")

    def _ghcr_probe(self, bearer: str, repository: str, package_exists: bool, repository_access: bool, tag: str) -> tuple[str, dict[str, Any]]:
        if not repository_access and not package_exists:
            return ABSENT, _diagnostic(provider="ghcr", operation=None,
                                       reason_code="REPOSITORY_ABSENT_FIRST_PUBLICATION", http_status=404,
                                       registry_error_code="NAME_UNKNOWN", auth_stage="repository_access",
                                       repository_identity="VERIFIED_SOURCE_REPOSITORY", manifest_result="NOT_QUERIED")
        if not repository_access:
            return UNKNOWN, _diagnostic(provider="ghcr", operation="registry_repository_access",
                                        reason_code="REPOSITORY_IDENTITY_UNVERIFIED", auth_stage="repository_access",
                                        repository_identity="FAILED")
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
            return EXISTS, _diagnostic(provider="ghcr", operation=None, reason_code="MANIFEST_EXISTS",
                                       http_status=response.status, auth_stage="manifest_query",
                                       repository_identity="VERIFIED_REGISTRY_REPOSITORY", manifest_result="VERIFIED_EXISTS")
        if response.status != 404:
            raise _http_failure(response, provider="ghcr", operation="manifest_query", auth_stage="manifest_query",
                                repository_identity="VERIFIED_REGISTRY_REPOSITORY", manifest_result="FAILED")
        code = self._ghcr_error_code(response)
        if code == "MANIFEST_UNKNOWN" and repository_access:
            return ABSENT, _diagnostic(provider="ghcr", operation=None, reason_code="MANIFEST_ABSENT",
                                       http_status=response.status, registry_error_code=code,
                                       auth_stage="manifest_query", repository_identity="VERIFIED_REGISTRY_REPOSITORY",
                                       manifest_result="VERIFIED_ABSENT")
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

    def _dockerhub_context(self, username: str, password: str) -> tuple[str, str]:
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
        access_url = f"https://registry-1.docker.io/v2/{DOCKERHUB_IMAGE}/tags/list?n=1"
        access_response = self.http.request(access_url, allowed_host="registry-1.docker.io",
                                            headers={"Authorization": f"Bearer {registry_token}"},
                                            provider="dockerhub", operation="registry_repository_access",
                                            auth_stage="registry_repository_access", repository_identity="VERIFIED_MANAGEMENT_API_REPOSITORY")
        if access_response.status != 200:
            reason = "TOKEN_SCOPE_INSUFFICIENT" if access_response.status in (401, 403) else (
                "REPOSITORY_IDENTITY_UNVERIFIED" if access_response.status == 404 else None)
            raise _http_failure(access_response, provider="dockerhub", operation="registry_repository_access",
                                auth_stage="registry_repository_access", repository_identity="FAILED" if access_response.status == 404 else "VERIFIED_MANAGEMENT_API_REPOSITORY",
                                reason_code=reason, message="Docker Hub registry repository access could not be verified")
        access_data = _json(access_response, "Docker Hub registry repository access check", provider="dockerhub",
                            operation="registry_repository_access", auth_stage="registry_repository_access",
                            repository_identity="VERIFIED_REGISTRY_REPOSITORY")
        if not isinstance(access_data, dict) or str(access_data.get("name", "")).lower() != DOCKERHUB_IMAGE or not isinstance(access_data.get("tags"), list):
            raise _failure("Docker Hub registry access response has an inconsistent identity", provider="dockerhub",
                           operation="registry_repository_access", reason_code="REPOSITORY_IDENTITY_UNVERIFIED",
                           http_status=access_response.status, auth_stage="registry_repository_access",
                           repository_identity="FAILED")
        return registry_token, DOCKERHUB_IMAGE

    def _dockerhub_probe(self, token: str, tag: str) -> tuple[str, dict[str, Any]]:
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
            return EXISTS, _diagnostic(provider="dockerhub", operation=None, reason_code="MANIFEST_EXISTS",
                                       http_status=response.status, auth_stage="manifest_query",
                                       repository_identity="VERIFIED_REGISTRY_REPOSITORY", manifest_result="VERIFIED_EXISTS")
        if response.status == 404:
            code = _registry_error_code(response)
            if code == "MANIFEST_UNKNOWN":
                # The authenticated Hub API and registry tags/list requests
                # already verified repository identity and access.
                return ABSENT, _diagnostic(provider="dockerhub", operation=None, reason_code="MANIFEST_ABSENT",
                                           http_status=response.status, registry_error_code=code,
                                           auth_stage="manifest_query", repository_identity="VERIFIED_REGISTRY_REPOSITORY",
                                           manifest_result="VERIFIED_ABSENT")
            if code in {"NAME_UNKNOWN", None}:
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
                  dockerhub_username: str, dockerhub_token: str) -> list[dict[str, Any]]:
        tags = self._tags(tag, tag_set, architecture)
        if github_token and actor:
            try:
                ghcr_context = self._ghcr_context(github_token, actor, repository, repository_id)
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
            ghcr_error = _failure("required GitHub credentials are unavailable", provider="ghcr",
                                  operation="credential_validation", reason_code="AUTHENTICATION_FAILED",
                                  auth_stage="github_cli_or_actions_token")
        if dockerhub_token and dockerhub_username:
            try:
                dockerhub_context = self._dockerhub_context(dockerhub_username, dockerhub_token)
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
            dockerhub_error = _failure("required Docker Hub credentials are unavailable", provider="dockerhub",
                                       operation="credential_validation", reason_code="AUTHENTICATION_FAILED",
                                       auth_stage="hub_management_api")
        results = []
        for provider, registry, context, context_error, probe in (
            ("ghcr", f"ghcr.io/{REPOSITORY}", ghcr_context, ghcr_error,
             lambda ctx, image_tag: self._ghcr_probe(ctx[0], ctx[1], ctx[2], ctx[3], image_tag)),
            ("dockerhub", f"docker.io/{DOCKERHUB_NAMESPACE}/{DOCKERHUB_REPOSITORY}", dockerhub_context, dockerhub_error,
             lambda ctx, image_tag: self._dockerhub_probe(ctx[0], image_tag)),
        ):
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
                results.append({"registry": registry, "tag": image_tag, "state": state,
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
    if any(item["state"] != ABSENT for item in results):
        raise SystemExit("registry preflight blocked: every destination must be CONFIRMED_ABSENT")


if __name__ == "__main__":
    main()
