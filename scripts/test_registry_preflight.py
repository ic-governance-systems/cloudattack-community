"""Synthetic fail-closed tests for registry preflight decisions."""
from __future__ import annotations

import json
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
    UNKNOWN,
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


class QueueHTTP:
    def __init__(self, *responses: Response):
        self.responses = list(responses)
        self.calls: list[tuple[str, str, dict[str, str]]] = []

    def request(self, url: str, *, allowed_host: str, method: str = "GET", data=None,
                headers=None, basic_auth=None, **diagnostic_context) -> Response:
        self.calls.append((method, url, headers or {}))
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
        path = "/orgs/ic-governance-systems/packages"
        self.assertEqual(
            _github_next(
                '<https://api.github.com/orgs/ic-governance-systems/packages?package_type=container&page=2>; rel="next", '
                '<https://api.github.com/orgs/ic-governance-systems/packages?package_type=container&page=3>; rel="last"',
                path,
            ),
            "https://api.github.com/orgs/ic-governance-systems/packages?package_type=container&page=2",
        )
        self.assertIsNone(_github_next('<https://api.github.com/orgs/ic-governance-systems/packages?page=1>; rel="last"', path))
        for link in (
            '<https://attacker.invalid/orgs/ic-governance-systems/packages?page=2>; rel="next"',
            '<https://api.github.com/orgs/another-org/packages?page=2>; rel="next"',
            '<https://api.github.com/orgs/ic-governance-systems/packages?page=2>; rel="next"; malformed',
        ):
            with self.subTest(link=link), self.assertRaises(PreflightError):
                _github_next(link, path)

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
        state = RegistryPreflight(http)._ghcr_probe("token", "ic-governance-systems/cloudattack-community", False, False, "v1.1.2")
        self.assertEqual(state[0], ABSENT)
        http = QueueHTTP(response(404, {"errors": [{"code": "NAME_UNKNOWN"}]}))
        state = RegistryPreflight(http)._ghcr_probe("token", "ic-governance-systems/cloudattack-community", True, False, "v1.1.2")
        self.assertEqual(state[0], UNKNOWN)

    def test_first_ghcr_package_and_existing_package_context(self):
        challenge = {"WWW-Authenticate": 'Bearer realm="https://ghcr.io/token",service="ghcr.io"'}
        first_package = QueueHTTP(
            response(200, {"id": 1262211584, "full_name": "ic-governance-systems/cloudattack-community"}),
            response(200, []),
            response(401, {}, headers=challenge),
            response(200, {"token": "ephemeral"}),
            response(404, {"errors": [{"code": "NAME_UNKNOWN"}]}),
        )
        state = RegistryPreflight(first_package)._ghcr_context(
            "gh-token", "ic-governance-systems", "ic-governance-systems/cloudattack-community", "1262211584"
        )
        self.assertEqual(state[2:], (False, False))
        self.assertEqual(RegistryPreflight()._ghcr_probe(*state, "v1.1.2")[0], ABSENT)

        existing_package = QueueHTTP(
            response(200, {"id": 1262211584, "full_name": "ic-governance-systems/cloudattack-community"}),
            response(200, [{"package_type": "container", "name": "cloudattack-community",
                            "owner": {"login": "ic-governance-systems"}}]),
            response(401, {}, headers=challenge),
            response(200, {"token": "ephemeral"}),
            response(200, {"name": "ic-governance-systems/cloudattack-community", "tags": []}),
        )
        state = RegistryPreflight(existing_package)._ghcr_context(
            "gh-token", "ic-governance-systems", "ic-governance-systems/cloudattack-community", "1262211584"
        )
        self.assertEqual(state[2:], (True, True))

    def test_ghcr_hidden_or_failed_package_access_is_unknown(self):
        challenge = {"WWW-Authenticate": 'Bearer realm="https://ghcr.io/token",service="ghcr.io"'}
        http = QueueHTTP(
            response(200, {"id": 1262211584, "full_name": "ic-governance-systems/cloudattack-community"}),
            response(200, [{"package_type": "container", "name": "cloudattack-community",
                            "owner": {"login": "ic-governance-systems"}}]),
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
            response(200, {"id": 1262211584, "full_name": "ic-governance-systems/cloudattack-community"}),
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
        state = RegistryPreflight(http)._dockerhub_probe("token", "v1.1.2-arm64")
        self.assertEqual(state[0], ABSENT)

    def test_dockerhub_existing_tag_and_ambiguous_absence(self):
        for media_type in (
            "application/vnd.oci.image.index.v1+json",
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
            "application/vnd.docker.distribution.manifest.v2+json",
        ):
            http = QueueHTTP(response(200, {"schemaVersion": 2, "mediaType": media_type}, media_type))
            state = RegistryPreflight(http)._dockerhub_probe("token", "v1.1.2-amd64")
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
            response(200, {"namespace": "chad38", "name": "cloudattack-community"}),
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
            response(200, {"namespace": "chad38", "name": "cloudattack-community"}),
            response(401, {}, headers=challenge),
            response(200, {"token": "registry-ephemeral"}),
            response(200, {"name": "chad38/cloudattack-community", "tags": []}),
        )
        self.assertEqual(RegistryPreflight(http)._dockerhub_context("owner", "password"),
                         ("registry-ephemeral", "chad38/cloudattack-community"))

    def test_full_preflight_checks_six_destinations_before_decision(self):
        class Decisions(RegistryPreflight):
            def _ghcr_context(self, *args):
                return "ghcr-token", "ic-governance-systems/cloudattack-community", True, True

            def _dockerhub_context(self, *args):
                return "hub-token"

            def _ghcr_probe(self, *args):
                return ABSENT, {"provider": "ghcr", "reason_code": "MANIFEST_ABSENT"}

            def _dockerhub_probe(self, *args):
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

    def test_unknown_context_in_one_registry_does_not_skip_other_registry_checks(self):
        class Decisions(RegistryPreflight):
            checked_hub: list[str] = []

            def _ghcr_context(self, *args):
                raise PreflightError("authentication failed")

            def _dockerhub_context(self, *args):
                return "hub-token"

            def _dockerhub_probe(self, token, tag):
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
        first_push = source.index("docker push")
        self.assertLess(initial, first_push)
        publish_step = source[source.index("id: image"):]
        self.assertNotIn('if docker buildx imagetools inspect "$ref"', publish_step)
        self.assertLess(publish_step.index("--tag-set platform"), publish_step.index("docker push"))
        self.assertLess(publish_step.index("--tag-set indexes"), publish_step.index("docker buildx imagetools create"))
        self.assertIn("GH_TOKEN: ${{ github.token }}", source[source.index("Confirm all registry destinations"):first_push])
        self.assertIn("DOCKERHUB_TOKEN: ${{ secrets.DOCKERHUB_TOKEN }}", source[source.index("Confirm all registry destinations"):first_push])


if __name__ == "__main__":
    unittest.main()
