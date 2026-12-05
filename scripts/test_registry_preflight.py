"""Synthetic fail-closed tests for registry preflight decisions."""
from __future__ import annotations

import json
import hashlib
from pathlib import Path
import socket
import ssl
import urllib.error
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch

from registry_preflight import (
    ABSENT,
    EXISTS,
    EXISTING_REPOSITORY,
    REPOSITORY_UNKNOWN,
    UNKNOWN,
    VERIFIED_ABSENT_PACKAGE,
    VERIFIED_EMPTY_REPOSITORY,
    _github_next,
    PreflightError,
    HTTPClient,
    RegistryPreflight,
    Response,
    main,
)


def response(status: int, body: object = None, content_type: str = "application/json", headers=None) -> Response:
    raw = b"" if body is None else json.dumps(body).encode()
    merged = {"Content-Type": content_type}
    if headers:
        merged.update(headers)
    return Response(status, merged, raw)


def gh_owner_repo():
    return {"id": 1262211584, "full_name": "ic-governance-systems/cloudattack-community",
            "owner": {"login": "ic-governance-systems", "id": 291577855, "type": "User"}}


def gh_owner_user():
    return {"login": "ic-governance-systems", "id": 291577855, "type": "User"}


def gh_package_record(repository_id="1262211584", repository_name="ic-governance-systems/cloudattack-community"):
    return {
        "name": "cloudattack-community", "package_type": "container", "owner": gh_owner_user(),
        "repository": {"id": repository_id, "full_name": repository_name, "owner": gh_owner_user()},
    }


def hub_repository(tags_enabled=True, rules=None):
    return {
        "namespace": "chad38", "name": "cloudattack-community",
        "permissions": {"read": True, "write": True, "admin": True},
        "immutable_tags_settings": {"enabled": tags_enabled, "rules": rules or ["v.*"]},
        "is_private": False,
    }


class QueueHTTP:
    def __init__(self, *responses: Response):
        self.responses = list(responses)
        self.calls: list[tuple[str, str, dict[str, str]]] = []
        self.credentials: list[tuple[str, str] | None] = []

    def request(self, url: str, *, allowed_host: str, method: str = "GET", data=None,
                headers=None, basic_auth=None, **diagnostic_context) -> Response:
        self.calls.append((method, url, headers or {}))
        self.credentials.append(basic_auth)
        if not self.responses:
            raise AssertionError(f"unexpected request to {url}")
        return self.responses.pop(0)


class RegistryPreflightTests(unittest.TestCase):
    def test_stable_tag_matrix(self):
        self.assertEqual(
            RegistryPreflight._tags("v1.1.2", "all", None),
            ["v1.1.2-amd64", "v1.1.2-arm64", "v1.1.2"],
        )
        self.assertEqual(RegistryPreflight._tags("v1.1.2", "platform", "arm64"), ["v1.1.2-arm64"])
        self.assertEqual(RegistryPreflight._tags("v1.1.2", "indexes", None), ["v1.1.2"])
        for tag in ("v1.1.2-rc.1", "latest", "v01.1.2", "v1.1"):
            with self.subTest(tag=tag), self.assertRaises(PreflightError):
                RegistryPreflight._tags(tag, "all", None)

    def test_github_inventory_pagination_is_complete_and_host_pinned(self):
        path = "/user/packages"
        self.assertEqual(
            _github_next(
                '<https://api.github.com/user/packages?package_type=container&page=2>; rel="next", '
                '<https://api.github.com/user/packages?package_type=container&page=3>; rel="last"',
                path,
            ),
            "https://api.github.com/user/packages?package_type=container&page=2",
        )
        self.assertIsNone(_github_next('<https://api.github.com/user/packages?page=1>; rel="last"', path))
        for link in (
            '<https://attacker.invalid/user/packages?page=2>; rel="next"',
            '<https://api.github.com/orgs/ic-governance-systems/packages?page=2>; rel="next"',
            '<https://api.github.com/user/packages?page=2>; rel="next"; malformed',
        ):
            with self.subTest(link=link), self.assertRaises(PreflightError):
                _github_next(link, path)

        inventory = QueueHTTP(
            response(200, gh_owner_user()),
            response(200, [], headers={"Link": '<https://api.github.com/user/packages?package_type=container&page=2>; rel="next"'}),
            response(200, []),
        )
        self.assertEqual(RegistryPreflight(inventory)._github_package_inventory(
            "owner-read-only-token", account_type="User", credential_kind="owner_user_token"
        ), VERIFIED_ABSENT_PACKAGE)
        self.assertEqual(len(inventory.calls), 3)

    def test_ghcr_existing_oci_and_docker_manifests(self):
        for media_type in (
            "application/vnd.oci.image.index.v1+json",
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
            "application/vnd.docker.distribution.manifest.v2+json",
        ):
            http = QueueHTTP(response(200, {"schemaVersion": 2, "mediaType": media_type}, media_type))
            state = RegistryPreflight(http)._ghcr_probe("token", "ic-governance-systems/cloudattack-community", True, True, "v1.1.2")
            self.assertEqual(state[0], EXISTS)

    def test_ghcr_only_typed_manifest_unknown_is_absent(self):
        http = QueueHTTP(response(404, {"errors": [{"code": "MANIFEST_UNKNOWN", "message": "missing"}]}))
        state = RegistryPreflight(http)._ghcr_probe("token", "ic-governance-systems/cloudattack-community", True, True, "v1.1.2")
        self.assertEqual(state[0], ABSENT)

    def test_ghcr_name_unknown_only_absent_for_proven_first_package_context(self):
        http = QueueHTTP(response(404, {"errors": [{"code": "NAME_UNKNOWN"}]}))
        state = RegistryPreflight(http)._ghcr_probe("token", "ic-governance-systems/cloudattack-community", VERIFIED_ABSENT_PACKAGE, False, "v1.1.2")
        self.assertEqual(state[0], ABSENT)
        http = QueueHTTP(response(404, {"errors": [{"code": "NAME_UNKNOWN"}]}))
        state = RegistryPreflight(http)._ghcr_probe("token", "ic-governance-systems/cloudattack-community", REPOSITORY_UNKNOWN, False, "v1.1.2")
        self.assertEqual(state[0], UNKNOWN)

    def test_first_ghcr_package_and_existing_package_context(self):
        challenge = {"WWW-Authenticate": 'Bearer realm="https://ghcr.io/token",service="ghcr.io"'}
        first_package = QueueHTTP(
            response(200, gh_owner_repo()),
            response(200, gh_owner_user()),
            response(200, []),
            response(401, {}, headers=challenge),
            response(200, {"token": "ephemeral"}),
            response(404, {"errors": [{"code": "NAME_UNKNOWN"}]}),
        )
        state = RegistryPreflight(first_package)._ghcr_context(
            "gh-token", "ic-governance-systems", "ic-governance-systems/cloudattack-community", "1262211584"
        )
        self.assertEqual(state[2:], (VERIFIED_ABSENT_PACKAGE, False))
        self.assertEqual(RegistryPreflight()._ghcr_probe(*state, "v1.1.2")[0], ABSENT)

        existing_package = QueueHTTP(
            response(200, gh_owner_repo()),
            response(200, gh_owner_user()),
            response(200, [{"package_type": "container", "name": "cloudattack-community",
                            "owner": {"login": "ic-governance-systems", "id": 291577855, "type": "User"}}]),
            response(200, gh_package_record()),
            response(401, {}, headers=challenge),
            response(200, {"token": "ephemeral"}),
            response(200, {"name": "ic-governance-systems/cloudattack-community", "tags": []}),
        )
        state = RegistryPreflight(existing_package)._ghcr_context(
            "gh-token", "ic-governance-systems", "ic-governance-systems/cloudattack-community", "1262211584"
        )
        self.assertEqual(state[2:], (EXISTING_REPOSITORY, True))

    def test_personal_owner_uses_authenticated_user_package_inventory_endpoint(self):
        challenge = {"WWW-Authenticate": 'Bearer realm="https://ghcr.io/token",service="ghcr.io"'}
        http = QueueHTTP(
            response(200, gh_owner_repo()),
            response(200, gh_owner_user()),
            response(200, []),
            response(401, {}, headers=challenge),
            response(200, {"token": "ephemeral"}),
            response(404, {"errors": [{"code": "NAME_UNKNOWN"}]}),
        )
        result = RegistryPreflight(http)._ghcr_context(
            "owner-token", "triggering-actor", "ic-governance-systems/cloudattack-community", "1262211584"
        )
        self.assertEqual(result[2:], (VERIFIED_ABSENT_PACKAGE, False))
        urls = [call[1] for call in http.calls]
        self.assertIn("https://api.github.com/user", urls)
        self.assertTrue(any(url.startswith("https://api.github.com/user/packages?package_type=container") for url in urls))
        self.assertFalse(any("/orgs/ic-governance-systems/packages" in url for url in urls))

    def test_actions_repository_token_cannot_claim_personal_package_absence(self):
        challenge = {"WWW-Authenticate": 'Bearer realm="https://ghcr.io/token",service="ghcr.io"'}
        http = QueueHTTP(
            response(200, gh_owner_repo()),
            response(401, {}, headers=challenge),
            response(200, {"token": "ephemeral"}),
            response(404, {"errors": [{"code": "NAME_UNKNOWN"}]}),
        )
        with self.assertRaises(PreflightError) as raised:
            RegistryPreflight(http)._ghcr_context(
                "workflow-token", "ic-governance-systems", "ic-governance-systems/cloudattack-community",
                "1262211584", credential_kind="actions_github_token",
            )
        self.assertEqual(raised.exception.diagnostic["reason_code"], "TOKEN_SCOPE_INSUFFICIENT")
        self.assertEqual(raised.exception.diagnostic["failed_operation"], "github_package_inventory")
        self.assertEqual(raised.exception.diagnostic["registry_error_code"], "NAME_UNKNOWN")
        self.assertFalse(any("api.github.com/user/packages" in call[1] for call in http.calls))

    def test_read_only_inventory_token_is_separate_from_actions_registry_credential(self):
        challenge = {"WWW-Authenticate": 'Bearer realm="https://ghcr.io/token",service="ghcr.io"'}
        http = QueueHTTP(
            response(200, gh_owner_repo()),
            response(200, gh_owner_user()),
            response(200, []),
            response(401, {}, headers=challenge),
            response(200, {"token": "ephemeral"}),
            response(404, {"errors": [{"code": "NAME_UNKNOWN"}]}),
        )
        result = RegistryPreflight(http)._ghcr_context(
            "workflow-github-token", "workflow-actor", "ic-governance-systems/cloudattack-community",
            "1262211584", credential_kind="actions_github_token", inventory_token="owner-read-only-token",
        )
        self.assertEqual(result[2:], (VERIFIED_ABSENT_PACKAGE, False))
        self.assertIn(("workflow-actor", "workflow-github-token"), http.credentials)
        self.assertNotIn(("ic-governance-systems", "owner-read-only-token"), http.credentials)
        package_calls = [call for call in http.calls if "api.github.com/user/packages" in call[1]]
        self.assertEqual(len(package_calls), 1)
        self.assertEqual(package_calls[0][2]["Authorization"], "Bearer owner-read-only-token")
        package_detail = [call for call in http.calls if call[1].endswith("/user/packages/container/cloudattack-community")]
        self.assertEqual(len(package_detail), 0)  # exact empty inventory requires no package detail lookup

    def test_actions_token_can_verify_existing_package_without_owner_inventory_token(self):
        challenge = {"WWW-Authenticate": 'Bearer realm="https://ghcr.io/token",service="ghcr.io"'}
        http = QueueHTTP(
            response(200, gh_owner_repo()),
            response(401, {}, headers=challenge),
            response(200, {"token": "ephemeral"}),
            response(200, {"name": "ic-governance-systems/cloudattack-community", "tags": ["v1.1.2-amd64"]}),
        )
        result = RegistryPreflight(http)._ghcr_context(
            "workflow-github-token", "workflow-actor", "ic-governance-systems/cloudattack-community",
            "1262211584", credential_kind="actions_github_token",
        )
        self.assertEqual(result[2:], (EXISTING_REPOSITORY, True))
        self.assertFalse(any("api.github.com/user/packages" in call[1] for call in http.calls))

    def test_inventory_found_but_actions_token_cannot_access_package_blocks(self):
        challenge = {"WWW-Authenticate": 'Bearer realm="https://ghcr.io/token",service="ghcr.io"'}
        http = QueueHTTP(
            response(200, gh_owner_repo()), response(200, gh_owner_user()),
            response(200, [{"package_type": "container", "name": "cloudattack-community",
                            "owner": {"login": "ic-governance-systems", "id": 291577855, "type": "User"}}]),
            response(200, gh_package_record()),
            response(401, {}, headers=challenge), response(200, {"token": "ephemeral"}),
            response(404, {"errors": [{"code": "NAME_UNKNOWN"}]}),
        )
        with self.assertRaises(PreflightError) as raised:
            RegistryPreflight(http)._ghcr_context(
                "workflow-github-token", "workflow-actor", "ic-governance-systems/cloudattack-community",
                "1262211584", credential_kind="actions_github_token", inventory_token="owner-read-only-token",
            )
        self.assertEqual(raised.exception.diagnostic["reason_code"], "TOKEN_SCOPE_INSUFFICIENT")
        self.assertNotIn("owner-read-only-token", str(raised.exception))

    def test_existing_package_must_be_associated_with_exact_source_repository(self):
        http = QueueHTTP(
            response(200, gh_owner_user()),
            response(200, [{"package_type": "container", "name": "cloudattack-community",
                            "owner": gh_owner_user()}]),
            response(200, gh_package_record(repository_id="999", repository_name="attacker/other")),
        )
        with self.assertRaises(PreflightError) as raised:
            RegistryPreflight(http)._github_package_inventory(
                "read-only-owner-token", account_type="User", credential_kind="owner_user_token"
            )
        self.assertEqual(raised.exception.diagnostic["reason_code"], "REPOSITORY_IDENTITY_UNVERIFIED")
        association_call = next(call for call in http.calls if call[1].endswith("/user/packages/container/cloudattack-community"))
        self.assertEqual(association_call[2]["Authorization"], "Bearer read-only-owner-token")

    def test_expired_inventory_token_and_incomplete_inventory_block_first_publication(self):
        expired = QueueHTTP(response(200, gh_owner_user()), response(401, {"message": "expired PAT secret"}))
        with self.assertRaises(PreflightError) as raised:
            RegistryPreflight(expired)._github_package_inventory(
                "expired-inventory-token", account_type="User", credential_kind="owner_user_token"
            )
        self.assertEqual(raised.exception.diagnostic["reason_code"], "AUTHENTICATION_FAILED")
        self.assertNotIn("expired PAT secret", json.dumps(raised.exception.diagnostic))
        self.assertNotIn("expired-inventory-token", str(raised.exception))

        incomplete = QueueHTTP(
            response(200, gh_owner_user()),
            response(200, [], headers={"Link": '<https://api.github.com/user/packages?package_type=container&page=2>; rel="next"'}),
            response(403, {"message": "permission denied"}),
        )
        with self.assertRaises(PreflightError) as raised:
            RegistryPreflight(incomplete)._github_package_inventory(
                "read-only-token", account_type="User", credential_kind="owner_user_token"
            )
        self.assertEqual(raised.exception.diagnostic["http_status"], 403)
        self.assertNotEqual(raised.exception.diagnostic["reason_code"], "REPOSITORY_NOT_FOUND")

    def test_published_manifest_verification_binds_header_body_config_and_push_digest(self):
        config = "sha256:" + "a" * 64
        body = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {"digest": config, "size": 123}, "layers": []}
        raw = json.dumps(body).encode()
        manifest_digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        valid = response(200, body, "application/vnd.oci.image.manifest.v1+json",
                         {"Docker-Content-Digest": manifest_digest})
        state = RegistryPreflight(QueueHTTP(valid))._ghcr_probe(
            "token", "ic-governance-systems/cloudattack-community", EXISTING_REPOSITORY, True,
            "v1.1.2-amd64", expected_config_digest=config, expected_manifest_digest=manifest_digest,
        )
        self.assertEqual(state[0], EXISTS)
        self.assertEqual(state[1]["config_digest"], config)
        self.assertEqual(state[1]["manifest_digest"], manifest_digest)

        for wrong_header, wrong_config in (("sha256:" + "b" * 64, config), (manifest_digest, "sha256:" + "c" * 64)):
            invalid = response(200, {**body, "config": {"digest": wrong_config}},
                               "application/vnd.oci.image.manifest.v1+json",
                               {"Docker-Content-Digest": wrong_header})
            with self.subTest(header=wrong_header, config=wrong_config), self.assertRaises(PreflightError):
                RegistryPreflight(QueueHTTP(invalid))._ghcr_probe(
                    "token", "ic-governance-systems/cloudattack-community", EXISTING_REPOSITORY, True,
                    "v1.1.2-amd64", expected_config_digest=config, expected_manifest_digest=manifest_digest,
                )
        index_body = {**body, "mediaType": "application/vnd.oci.image.index.v1+json"}
        index_raw = json.dumps(index_body).encode()
        index_digest = "sha256:" + hashlib.sha256(index_raw).hexdigest()
        with self.assertRaises(PreflightError):
            RegistryPreflight(QueueHTTP(response(
                200, index_body, "application/vnd.oci.image.index.v1+json",
                {"Docker-Content-Digest": index_digest},
            )))._ghcr_probe(
                "token", "ic-governance-systems/cloudattack-community", EXISTING_REPOSITORY, True,
                "v1.1.2-amd64", expected_config_digest=config, expected_manifest_digest=index_digest,
            )

    def test_personal_namespace_identity_is_pinned_to_verified_user(self):
        wrong_owner = gh_owner_repo()
        wrong_owner["owner"] = {"login": "ic-governance-systems", "id": 291577855, "type": "Organization"}
        http = QueueHTTP(response(200, wrong_owner))
        with self.assertRaises(PreflightError) as raised:
            RegistryPreflight(http)._github_identity(
                "token", "ic-governance-systems/cloudattack-community", "1262211584"
            )
        self.assertEqual(raised.exception.diagnostic["reason_code"], "REPOSITORY_IDENTITY_UNVERIFIED")

    def test_ghcr_hidden_or_failed_package_access_is_unknown(self):
        challenge = {"WWW-Authenticate": 'Bearer realm="https://ghcr.io/token",service="ghcr.io"'}
        http = QueueHTTP(
            response(200, gh_owner_repo()),
            response(200, gh_owner_user()),
            response(200, [{"package_type": "container", "name": "cloudattack-community",
                            "owner": {"login": "ic-governance-systems", "id": 291577855, "type": "User"}}]),
            response(200, gh_package_record()),
            response(401, {}, headers=challenge),
            response(200, {"token": "ephemeral"}),
            response(404, {"errors": [{"code": "NAME_UNKNOWN"}]}),
        )
        with self.assertRaises(PreflightError):
            RegistryPreflight(http)._ghcr_context(
                "gh-token", "ic-governance-systems", "ic-governance-systems/cloudattack-community", "1262211584"
            )

    def test_ghcr_token_exchange_failure_is_not_absence(self):
        challenge = {"WWW-Authenticate": 'Bearer realm="https://ghcr.io/token",service="ghcr.io"'}
        http = QueueHTTP(
            response(200, gh_owner_repo()),
            response(200, gh_owner_user()),
            response(200, []),
            response(401, {}, headers=challenge),
            response(403, {"errors": [{"code": "DENIED"}]}),
        )
        with self.assertRaises(PreflightError):
            RegistryPreflight(http)._ghcr_context(
                "gh-token", "ic-governance-systems", "ic-governance-systems/cloudattack-community", "1262211584"
            )

    def test_ghcr_http_errors_and_unexpected_responses_are_unknown(self):
        expected_reasons = {
            401: "AUTHENTICATION_FAILED",
            403: "TOKEN_SCOPE_INSUFFICIENT",
            429: "RATE_LIMITED",
            500: "REGISTRY_SERVER_ERROR",
            502: "REGISTRY_SERVER_ERROR",
            503: "REGISTRY_SERVER_ERROR",
            504: "REGISTRY_SERVER_ERROR",
            302: "UNEXPECTED_REDIRECT",
        }
        for status, reason in expected_reasons.items():
            http = QueueHTTP(response(status, {"errors": [{"code": "DENIED"}]}))
            with self.subTest(status=status), self.assertRaises(PreflightError) as raised:
                RegistryPreflight(http)._ghcr_probe("token", "ic-governance-systems/cloudattack-community", True, True, "v1.1.2")
            diagnostic = raised.exception.diagnostic
            self.assertEqual(diagnostic["reason_code"], reason)
            self.assertEqual(diagnostic["http_status"], status)
            self.assertEqual(diagnostic["provider"], "ghcr")
            self.assertEqual(diagnostic["failed_operation"], "manifest_query")
        for body, content_type in (
            ({"errors": [{"code": "DENIED"}]}, "application/json"),
            ({"errors": [{"code": "MANIFEST_UNKNOWN"}, {"code": "NAME_UNKNOWN"}]}, "application/json"),
            ({"schemaVersion": 1}, "application/vnd.oci.image.manifest.v1+json"),
            ({"schemaVersion": 2}, "application/x-unexpected"),
            ({"schemaVersion": 2, "mediaType": "application/x-unexpected"}, "application/vnd.oci.image.manifest.v1+json"),
            ({"schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json"},
             "application/vnd.oci.image.manifest.v1+json"),
        ):
            status = 404 if "errors" in body else 200
            http = QueueHTTP(response(status, body, content_type))
            try:
                state = RegistryPreflight(http)._ghcr_probe("token", "ic-governance-systems/cloudattack-community", True, True, "v1.1.2")
            except PreflightError:
                state = UNKNOWN
            self.assertEqual(state, UNKNOWN)

    def test_dockerhub_empty_existing_repository_allows_structured_absence(self):
        http = QueueHTTP(response(404, {"errors": [{"code": "MANIFEST_UNKNOWN"}]}))
        state = RegistryPreflight(http)._dockerhub_probe("token", "v1.1.2-arm64", VERIFIED_EMPTY_REPOSITORY, frozenset())
        self.assertEqual(state[0], ABSENT)

    def test_dockerhub_existing_tag_and_ambiguous_absence(self):
        for media_type in (
            "application/vnd.oci.image.index.v1+json",
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
            "application/vnd.docker.distribution.manifest.v2+json",
        ):
            http = QueueHTTP(response(200, {"schemaVersion": 2, "mediaType": media_type}, media_type))
            state = RegistryPreflight(http)._dockerhub_probe("token", "v1.1.2-amd64", EXISTING_REPOSITORY, frozenset({"v1.1.2-amd64"}))
            self.assertEqual(state[0], EXISTS)
        mismatch = QueueHTTP(response(
            200,
            {"schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json"},
            "application/vnd.oci.image.manifest.v1+json",
        ))
        with self.assertRaises(PreflightError):
            RegistryPreflight(mismatch)._dockerhub_probe("token", "v1.1.2-amd64")
        for status, body in (
            (401, {"errors": [{"code": "UNAUTHORIZED"}]}),
            (403, {"errors": [{"code": "DENIED"}]}),
            (404, {"errors": [{"code": "NAME_UNKNOWN"}]}),
            (429, {"errors": [{"code": "TOOMANYREQUESTS"}]}),
            (503, {"errors": [{"code": "UNKNOWN"}]}),
            (302, {"errors": [{"code": "UNKNOWN"}]}),
        ):
            http = QueueHTTP(response(status, body))
            try:
                state = RegistryPreflight(http)._dockerhub_probe("token", "v1.1.2")[0]
            except PreflightError:
                state = UNKNOWN
            self.assertEqual(state, UNKNOWN, (status, body))

    def test_http_client_rejects_redirect_targets_and_transport_failures(self):
        class Redirect:
            calls = []

            def open(self, request, timeout):
                self.calls.append(request.full_url)
                raise urllib.error.HTTPError(
                    request.full_url, 302, "redirect", {"Location": "https://attacker.invalid/token"}, None
                )

        redirect = Redirect()
        client = HTTPClient(opener=redirect)
        with self.assertRaises(PreflightError) as redirect_error:
            client.request("https://hub.docker.com/v2/auth/token", allowed_host="hub.docker.com",
                           provider="dockerhub", operation="hub_management_token_exchange")
        self.assertEqual(redirect_error.exception.diagnostic["reason_code"], "UNEXPECTED_REDIRECT")
        self.assertEqual(redirect.calls, ["https://hub.docker.com/v2/auth/token"])
        with self.assertRaises(PreflightError):
            client.request("https://attacker.invalid/token", allowed_host="hub.docker.com")

        for error, expected_reason in (
            (urllib.error.URLError(socket.gaierror("secret-bearing DNS detail")), "DNS_RESOLUTION_FAILED"),
            (urllib.error.URLError("secret-bearing network detail"), "NETWORK_ERROR"),
            (TimeoutError("secret-bearing timeout detail"), "NETWORK_TIMEOUT"),
            (ssl.SSLCertVerificationError("secret-bearing certificate detail"), "TLS_VERIFICATION_FAILED"),
        ):
            class Failed:
                def open(self, request, timeout):
                    raise error

            with self.subTest(error=type(error).__name__), self.assertRaises(PreflightError) as raised:
                HTTPClient(opener=Failed()).request("https://ghcr.io/v2/", allowed_host="ghcr.io",
                                                    provider="ghcr", operation="registry_auth_challenge")
            self.assertNotIn("secret-bearing", str(raised.exception))
            self.assertNotIn("secret-bearing", json.dumps(raised.exception.diagnostic))
            self.assertEqual(raised.exception.diagnostic["reason_code"], expected_reason)

    def test_unknown_diagnostics_classify_http_auth_and_redact_response_text(self):
        secret = "PAT-do-not-leak"
        http = QueueHTTP(response(403, {"errors": [{"code": "DENIED", "message": secret}]}))
        with self.assertRaises(PreflightError) as raised:
            RegistryPreflight(http)._ghcr_probe(
                "bearer", "ic-governance-systems/cloudattack-community", True, True, "v1.1.2"
            )
        diagnostic = raised.exception.diagnostic
        self.assertEqual(diagnostic["provider"], "ghcr")
        self.assertEqual(diagnostic["failed_operation"], "manifest_query")
        self.assertEqual(diagnostic["reason_code"], "TOKEN_SCOPE_INSUFFICIENT")
        self.assertEqual(diagnostic["http_status"], 403)
        self.assertEqual(diagnostic["registry_error_code"], "DENIED")
        self.assertEqual(diagnostic["authentication_stage"], "manifest_query")
        self.assertEqual(diagnostic["repository_identity_verification"], "VERIFIED_REGISTRY_REPOSITORY")
        self.assertEqual(diagnostic["manifest_verification_result"], "FAILED")
        self.assertNotIn(secret, json.dumps(diagnostic))
        self.assertNotIn("message", json.dumps(diagnostic))

        unsafe_code = "PATSHOULDNEVERBEANERRORCODE"
        unknown = QueueHTTP(response(404, {"errors": [{"code": unsafe_code}]}))
        with self.assertRaises(PreflightError) as unknown_error:
            RegistryPreflight(unknown)._ghcr_probe(
                "bearer", "ic-governance-systems/cloudattack-community", True, True, "v1.1.2"
            )
        self.assertIsNone(unknown_error.exception.diagnostic["registry_error_code"])
        self.assertNotIn(unsafe_code, json.dumps(unknown_error.exception.diagnostic))

    def test_concealed_auth_error_is_not_reported_as_confirmed_absence(self):
        for provider, probe in (
            ("ghcr", lambda http: RegistryPreflight(http)._ghcr_probe(
                "bearer", "ic-governance-systems/cloudattack-community", True, True, "v1.1.2")),
            ("dockerhub", lambda http: RegistryPreflight(http)._dockerhub_probe("bearer", "v1.1.2")),
        ):
            http = QueueHTTP(response(404, {"errors": [{"code": "DENIED"}]}))
            with self.subTest(provider=provider), self.assertRaises(PreflightError) as raised:
                probe(http)
            self.assertEqual(raised.exception.diagnostic["reason_code"], "AUTHORIZATION_FAILED")
            self.assertEqual(raised.exception.diagnostic["http_status"], 404)

    def test_dockerhub_management_and_registry_auth_failures_are_distinct(self):
        hub = QueueHTTP(response(401, {"detail": "private"}))
        with self.assertRaises(PreflightError) as hub_error:
            RegistryPreflight(hub)._dockerhub_context("owner", "password")
        self.assertEqual(hub_error.exception.diagnostic["reason_code"], "AUTHENTICATION_FAILED")
        self.assertEqual(hub_error.exception.diagnostic["authentication_stage"], "hub_management_api")

        challenge = {"WWW-Authenticate": 'Bearer realm="https://auth.docker.io/token",service="registry.docker.io"'}
        registry = QueueHTTP(
            response(200, {"access_token": "ephemeral"}),
            response(200, hub_repository()),
            response(200, {"count": 0, "next": None, "results": []}),
            response(401, {}, headers=challenge),
            response(403, {"errors": [{"code": "DENIED"}]}),
        )
        with self.assertRaises(PreflightError) as registry_error:
            RegistryPreflight(registry)._dockerhub_context("owner", "password")
        self.assertEqual(registry_error.exception.diagnostic["reason_code"], "TOKEN_SCOPE_INSUFFICIENT")
        self.assertEqual(registry_error.exception.diagnostic["authentication_stage"], "registry_token_exchange")
        self.assertEqual(registry_error.exception.diagnostic["registry_error_code"], "DENIED")

    def test_all_unknown_results_have_actionable_sanitized_diagnostics(self):
        result = RegistryPreflight().preflight(
            tag="v1.1.2", tag_set="all", architecture=None,
            repository="ic-governance-systems/cloudattack-community", repository_id="1262211584",
            actor="", github_token="", dockerhub_username="", dockerhub_token="",
        )
        self.assertEqual(len(result), 6)
        required = {
            "provider", "failed_operation", "reason_code", "http_status", "registry_error_code",
            "authentication_stage", "repository_identity_verification", "manifest_verification_result",
        }
        for item in result:
            self.assertEqual(item["state"], UNKNOWN)
            self.assertTrue(required.issubset(item["diagnostic"]))
            self.assertEqual(item["diagnostic"]["provider"], "ghcr" if item["registry"].startswith("ghcr.io/") else "dockerhub")
            self.assertTrue(item["diagnostic"]["reason_code"])
            encoded = json.dumps(item["diagnostic"]).lower()
            self.assertNotIn("pat-do-not-leak", encoded)
            self.assertNotIn("bearer-secret", encoded)

    def test_bad_repository_and_provider_context_fail_closed(self):
        http = QueueHTTP(response(404, {"detail": "not found"}))
        with self.assertRaises(PreflightError):
            RegistryPreflight(http)._dockerhub_context("owner", "password")
        http = QueueHTTP(response(401, {}))
        with self.assertRaises(PreflightError):
            RegistryPreflight(http)._dockerhub_context("owner", "password")
        http = QueueHTTP(response(401, {}, "text/plain"))
        with self.assertRaises(PreflightError):
            RegistryPreflight(http)._ghcr_context("token", "actor", "ic-governance-systems/cloudattack-community", "1262211584")

    def test_dockerhub_empty_repository_is_confirmed_by_exact_repository_identity(self):
        challenge = {"WWW-Authenticate": 'Bearer realm="https://auth.docker.io/token",service="registry.docker.io"'}
        http = QueueHTTP(
            response(200, {"access_token": "ephemeral"}),
            response(200, hub_repository()),
            response(200, {"count": 0, "next": None, "results": []}),
            response(401, {}, headers=challenge),
            response(200, {"token": "registry-ephemeral"}),
            response(404, {"errors": [{"code": "NAME_UNKNOWN"}]}),
        )
        self.assertEqual(RegistryPreflight(http)._dockerhub_context("owner", "password"),
                         ("registry-ephemeral", "chad38/cloudattack-community", VERIFIED_EMPTY_REPOSITORY, frozenset()))

    def test_dockerhub_management_tag_inventory_is_complete_and_paginated(self):
        http = QueueHTTP(
            response(200, {"count": 2, "next": "https://hub.docker.com/v2/namespaces/chad38/repositories/cloudattack-community/tags?page=2&page_size=100",
                           "results": [{"name": "v1.1.0"}]}),
            response(200, {"count": 2, "next": None, "results": [{"name": "v1.1.0-amd64"}]}),
        )
        names = RegistryPreflight(http)._dockerhub_tag_inventory("secret-token")
        self.assertEqual(names, {"v1.1.0", "v1.1.0-amd64"})
        self.assertEqual(len(http.calls), 2)
        self.assertTrue(all(call[1].startswith("https://hub.docker.com/v2/namespaces/chad38/repositories/cloudattack-community/tags")
                            for call in http.calls))
        incomplete = QueueHTTP(response(200, {"count": 2, "next": None, "results": [{"name": "v1.1.0"}]}))
        with self.assertRaises(PreflightError) as raised:
            RegistryPreflight(incomplete)._dockerhub_tag_inventory("secret-token")
        self.assertEqual(raised.exception.diagnostic["reason_code"], "RESPONSE_SCHEMA_INVALID")

    def test_dockerhub_distribution_tag_inventory_paginates_and_pins_host(self):
        path = "https://registry-1.docker.io/v2/chad38/cloudattack-community/tags/list"
        http = QueueHTTP(
            response(200, {"name": "chad38/cloudattack-community", "tags": ["v1.1.0-amd64"]}, headers={
                "Link": f'<{path}?n=100&last=v1.1.0-amd64>; rel="next"'}),
            response(200, {"name": "chad38/cloudattack-community", "tags": ["v1.1.0"]}),
        )
        self.assertEqual(RegistryPreflight(http)._dockerhub_registry_tags("registry-token"),
                         {"v1.1.0-amd64", "v1.1.0"})
        unsafe = QueueHTTP(response(200, {"name": "chad38/cloudattack-community", "tags": ["v1.1.0"]}, headers={
            "Link": '<https://attacker.invalid/tags?n=100&last=v1.1.0>; rel="next"'}))
        with self.assertRaises(PreflightError):
            RegistryPreflight(unsafe)._dockerhub_registry_tags("registry-token")

    def test_dockerhub_first_publication_requires_verified_owner_policy_and_empty_inventory(self):
        challenge = {"WWW-Authenticate": 'Bearer realm="https://auth.docker.io/token",service="registry.docker.io"'}

        def context_responses(repo, hub_tags, registry_tags_response):
            return [
                response(200, {"access_token": "ephemeral"}),
                response(200, repo),
                response(200, {"count": len(hub_tags), "next": None,
                               "results": [{"name": name} for name in hub_tags]}),
                response(401, {}, headers=challenge),
                response(200, {"token": "registry-ephemeral"}),
                registry_tags_response,
            ]

        empty = QueueHTTP(*context_responses(
            hub_repository(), [], response(404, {"errors": [{"code": "NAME_UNKNOWN"}]})))
        context = RegistryPreflight(empty)._dockerhub_context("owner", "password", ["v1.1.2-amd64"])
        self.assertEqual(context[2:], (VERIFIED_EMPTY_REPOSITORY, frozenset()))

        concealed_with_existing_hub_tags = QueueHTTP(*context_responses(
            hub_repository(), ["v1.1.0"], response(404, {"errors": [{"code": "NAME_UNKNOWN"}]})))
        with self.assertRaises(PreflightError):
            RegistryPreflight(concealed_with_existing_hub_tags)._dockerhub_context(
                "owner", "password", ["v1.1.2-amd64"])

        registry_reports_unlisted_tag = QueueHTTP(*context_responses(
            hub_repository(), [], response(200, {"name": "chad38/cloudattack-community", "tags": ["v1.1.0"]})))
        with self.assertRaises(PreflightError):
            RegistryPreflight(registry_reports_unlisted_tag)._dockerhub_context(
                "owner", "password", ["v1.1.2-amd64"])

        insecure_policy = QueueHTTP(*context_responses(
            hub_repository(tags_enabled=False), [], response(404, {"errors": [{"code": "NAME_UNKNOWN"}]})))
        with self.assertRaises(PreflightError):
            RegistryPreflight(insecure_policy)._dockerhub_context("owner", "password", ["v1.1.2-amd64"])

        missing_write = hub_repository()
        missing_write["permissions"]["write"] = False
        unauthorized = QueueHTTP(*context_responses(
            missing_write, [], response(404, {"errors": [{"code": "NAME_UNKNOWN"}]})))
        with self.assertRaises(PreflightError):
            RegistryPreflight(unauthorized)._dockerhub_context("owner", "password", ["v1.1.2-amd64"])

        wrong_immutable_pattern = QueueHTTP(*context_responses(
            hub_repository(rules=["latest"]), [], response(404, {"errors": [{"code": "NAME_UNKNOWN"}]})))
        with self.assertRaises(PreflightError):
            RegistryPreflight(wrong_immutable_pattern)._dockerhub_context(
                "owner", "password", ["v1.1.2-amd64"])

    def test_dockerhub_manifest_and_management_inventory_must_agree(self):
        present = QueueHTTP(response(
            200,
            {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json"},
            "application/vnd.oci.image.manifest.v1+json",
        ))
        self.assertEqual(RegistryPreflight(present)._dockerhub_probe(
            "token", "v1.1.2-amd64", EXISTING_REPOSITORY, frozenset({"v1.1.2-amd64"}))[0], EXISTS)

        with self.assertRaises(PreflightError):
            RegistryPreflight(QueueHTTP(response(
                200,
                {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json"},
                "application/vnd.oci.image.manifest.v1+json",
            )))._dockerhub_probe("token", "v1.1.2-amd64", VERIFIED_EMPTY_REPOSITORY, frozenset())

    def test_full_preflight_checks_six_destinations_before_decision(self):
        class Decisions(RegistryPreflight):
            def _ghcr_context(self, *args, **kwargs):
                return "ghcr-token", "ic-governance-systems/cloudattack-community", EXISTING_REPOSITORY, True

            def _dockerhub_context(self, *args):
                return "hub-token", "chad38/cloudattack-community", VERIFIED_EMPTY_REPOSITORY, frozenset()

            def _ghcr_probe(self, *args, **kwargs):
                return ABSENT, {"provider": "ghcr", "reason_code": "MANIFEST_ABSENT"}

            def _dockerhub_probe(self, *args, **kwargs):
                return UNKNOWN, {"provider": "dockerhub", "reason_code": "AUTHENTICATION_FAILED"}

        result = Decisions().preflight(
            tag="v1.1.2", tag_set="all", architecture=None,
            repository="ic-governance-systems/cloudattack-community", repository_id="1262211584",
            actor="actor", github_token="gh-token", dockerhub_username="owner", dockerhub_token="hub-token",
        )
        self.assertEqual(len(result), 6)
        self.assertTrue(all(item["state"] == ABSENT for item in result[:3]))
        self.assertTrue(all(item["state"] == UNKNOWN for item in result[3:]))

    def test_unknown_at_either_registry_blocks_cli_preflight(self):
        for unknown_registry in ("ghcr.io/ic-governance-systems/cloudattack-community",
                                 "docker.io/chad38/cloudattack-community"):
            results = [
                {"registry": registry, "tag": "v1.1.2", "state": UNKNOWN if registry == unknown_registry else ABSENT}
                for registry in ("ghcr.io/ic-governance-systems/cloudattack-community",
                                 "docker.io/chad38/cloudattack-community")
            ]
            with patch("registry_preflight.RegistryPreflight.preflight", return_value=results), \
                    patch("sys.argv", ["registry_preflight.py", "--release-tag", "v1.1.2"]), \
                    redirect_stdout(StringIO()), self.assertRaises(SystemExit):
                main()

    def test_cli_maps_inventory_secret_to_preflight_without_serializing_it(self):
        captured = {}
        results = [{"registry": "ghcr.io/ic-governance-systems/cloudattack-community",
                    "tag": f"v1.1.2-{arch}", "state": ABSENT,
                    "repository_classification": VERIFIED_ABSENT_PACKAGE,
                    "diagnostic": {"reason_code": "MANIFEST_ABSENT"}}
                   for arch in ("amd64", "arm64")]
        results.append({"registry": "ghcr.io/ic-governance-systems/cloudattack-community", "tag": "v1.1.2",
                        "state": ABSENT, "repository_classification": VERIFIED_ABSENT_PACKAGE,
                        "diagnostic": {"reason_code": "MANIFEST_ABSENT"}})
        results.extend({"registry": "docker.io/chad38/cloudattack-community", "tag": tag,
                        "state": ABSENT, "repository_classification": VERIFIED_EMPTY_REPOSITORY,
                        "diagnostic": {"reason_code": "MANIFEST_ABSENT"}}
                       for tag in ("v1.1.2-amd64", "v1.1.2-arm64", "v1.1.2"))

        def capture(self, **kwargs):
            captured.update(kwargs)
            return results

        secret = "temporary-owner-inventory-token"
        stdout = StringIO()
        with patch("registry_preflight.RegistryPreflight.preflight", capture), \
                patch("sys.argv", ["registry_preflight.py", "--release-tag", "v1.1.2"]), \
                patch.dict("os.environ", {"GITHUB_REPOSITORY": "ic-governance-systems/cloudattack-community",
                                          "GITHUB_REPOSITORY_ID": "1262211584", "GITHUB_ACTOR": "ic-governance-systems",
                                          "GH_TOKEN": "workflow-or-owner-token", "GHCR_INVENTORY_TOKEN": secret,
                                          "DOCKERHUB_USERNAME": "docker-owner", "DOCKERHUB_TOKEN": "docker-token"}, clear=True), \
                redirect_stdout(stdout):
            main()
        self.assertEqual(captured["ghcr_inventory_token"], secret)
        self.assertEqual(captured["github_token"], "workflow-or-owner-token")
        self.assertNotIn(secret, stdout.getvalue())

    def test_unknown_context_in_one_registry_does_not_skip_other_registry_checks(self):
        class Decisions(RegistryPreflight):
            checked_hub: list[str] = []

            def _ghcr_context(self, *args, **kwargs):
                raise PreflightError("authentication failed")

            def _dockerhub_context(self, *args):
                return "hub-token", "chad38/cloudattack-community", VERIFIED_EMPTY_REPOSITORY, frozenset()

            def _dockerhub_probe(self, token, tag, *args, **kwargs):
                self.checked_hub.append(tag)
                return ABSENT, {"provider": "dockerhub", "reason_code": "MANIFEST_ABSENT"}

        checker = Decisions()
        result = checker.preflight(
            tag="v1.1.2", tag_set="all", architecture=None,
            repository="ic-governance-systems/cloudattack-community", repository_id="1262211584",
            actor="actor", github_token="gh-token", dockerhub_username="owner", dockerhub_token="hub-token",
        )
        self.assertEqual(len(checker.checked_hub), 3)
        self.assertEqual([item["state"] for item in result[:3]], [UNKNOWN] * 3)
        self.assertEqual([item["state"] for item in result[3:]], [ABSENT] * 3)
        self.assertEqual([item["diagnostic"]["provider"] for item in result[:3]], ["ghcr"] * 3)

    def test_preflight_context_rejects_wrong_github_identity(self):
        with self.assertRaises(PreflightError):
            RegistryPreflight()._github_identity("token", "attacker/repo", "1")

    def test_workflow_preflights_all_targets_before_first_write_and_rechecks(self):
        workflow = Path(__file__).parents[1] / ".github" / "workflows" / "container.yml"
        source = workflow.read_text(encoding="utf-8")
        initial = source.index("--tag-set all")
        first_push = source.index('ghcr_digest="$(push_and_read_digest')
        self.assertLess(initial, first_push)
        publish_step = source[source.index("id: image"):]
        self.assertNotIn('if docker buildx imagetools inspect "$ref"', publish_step)
        self.assertLess(publish_step.index("--tag-set platform"), publish_step.index('ghcr_digest="$(push_and_read_digest'))
        self.assertLess(publish_step.index("--tag-set indexes"), publish_step.index("docker buildx imagetools create"))
        self.assertIn("GH_TOKEN: ${{ github.token }}", source[source.index("Confirm all registry destinations"):first_push])
        self.assertIn("DOCKERHUB_TOKEN: ${{ secrets.DOCKERHUB_TOKEN }}", source[source.index("Confirm all registry destinations"):first_push])
        inventory_start = source.index("GHCR_INVENTORY_TOKEN: ${{ secrets.GHCR_INVENTORY_TOKEN }}")
        inventory_end = source.index("      - name: Publish the same qualified images")
        self.assertLess(inventory_start, inventory_end)
        self.assertNotIn("GHCR_INVENTORY_TOKEN", source[inventory_end:])
        self.assertEqual(source.count("GHCR_INVENTORY_TOKEN: ${{ secrets.GHCR_INVENTORY_TOKEN }}"), 3)
        first_ghcr_push = source.index("Publish the first qualified GHCR platform image")
        package_check = source.index("Verify first GHCR package association and qualified image")
        later_publication = source.index("Publish the same qualified images")
        self.assertLess(first_ghcr_push, package_check)
        self.assertLess(package_check, later_publication)
        package_check_block = source[package_check:later_publication]
        self.assertEqual(package_check_block.count("python "), 1)
        self.assertNotIn("docker ", package_check_block)
        self.assertIn("--require-existing", source)
        self.assertIn("--expected-config-digest", source)
        self.assertIn("--expected-manifest-digest", source)
        publish_step = source[source.index("id: image"):]
        self.assertLess(publish_step.index("--registry ghcr --require-existing"), publish_step.index("--registry dockerhub"))
        self.assertLess(publish_step.index("--registry dockerhub"), publish_step.index('dockerhub_digest="$(push_and_read_digest'))


if __name__ == "__main__":
    unittest.main()
