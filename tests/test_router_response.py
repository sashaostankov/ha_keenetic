"""Exercise router setup without requiring Home Assistant or aiohttp in CI."""

import ast
import asyncio
import json
import logging
import re
from hashlib import md5, sha256
from ipaddress import IPv4Address, ip_address
from urllib.parse import urlparse
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch


class ClientError(Exception):
    pass


def load_router():
    path = (
        Path(__file__).resolve().parents[1]
        / "custom_components" / "ha_keenetic" / "keenetic.py"
    )
    tree = ast.parse(path.read_text(encoding="utf-8"))
    body = [
        node for node in tree.body
        if (isinstance(node, ast.ImportFrom) and node.module == "__future__")
        or (isinstance(node, ast.ClassDef) and node.name in {
            "Router", "KeeneticResponseError", "KeeneticAuthError",
            "KeeneticTokenFormatError", "KeeneticTokenRejected",
            "KeeneticAddressError", "KeeneticFingerprintError",
            "KeeneticDNSInputError", "KeeneticDNSPersistError",
        })
        or (isinstance(node, ast.FunctionDef) and node.name in {
            "parse_router_address", "_router_url",
        })
    ]
    namespace = {
        "_LOGGER": logging.getLogger(__name__),
        "aiohttp": SimpleNamespace(
            ClientError=ClientError, Fingerprint=lambda digest: SimpleNamespace(digest=digest)
        ),
        "ip_address": ip_address,
        "IPv4Address": IPv4Address,
        "urlparse": urlparse,
        "asyncio": asyncio,
        "re": re,
        "md5": md5,
        "sha256": sha256,
    }
    exec(compile(ast.Module(body=body, type_ignores=[]), str(path), "exec"), namespace)
    return namespace


router_code = load_router()
Router = router_code["Router"]
KeeneticResponseError = router_code["KeeneticResponseError"]
KeeneticAddressError = router_code["KeeneticAddressError"]
KeeneticFingerprintError = router_code["KeeneticFingerprintError"]
parse_router_address = router_code["parse_router_address"]
KeeneticAuthError = router_code["KeeneticAuthError"]
KeeneticTokenFormatError = router_code["KeeneticTokenFormatError"]
KeeneticTokenRejected = router_code["KeeneticTokenRejected"]


class Response:
    def __init__(self, status=200, content_type=None, body="", *, headers=None):
        self.status = status
        self.headers = dict(headers or {})
        if content_type is not None:
            self.headers["Content-Type"] = content_type
        self.content_type = (content_type or "application/octet-stream").split(";")[0]
        self.body = body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        pass

    async def json(self):
        return json.loads(self.body)

    async def text(self):
        return self.body


class RouterResponseTests(unittest.IsolatedAsyncioTestCase):
    async def test_token_requests_accept_ip_literals_on_http_and_https(self):
        for address, port, expected in (
            ("192.0.2.1", None, "http://192.0.2.1:80"),
            ("http://192.0.2.1/", 8080, "http://192.0.2.1:8080"),
            ("https://192.0.2.1", None, "https://192.0.2.1:443"),
            ("https://192.0.2.1:8443/", 80, "https://192.0.2.1:8443"),
            ("2001:db8::1", None, "http://[2001:db8::1]:80"),
            ("https://[2001:db8::1]", None, "https://[2001:db8::1]:443"),
        ):
            with self.subTest(address=address, port=port):
                session = SimpleNamespace(request=Mock(return_value=Response(
                    200, "application/json", "{}"
                )))
                router = Router(session, host=address, port=port, token="test-token")
                await router.show_identification()
                request = session.request.call_args.kwargs
                self.assertEqual(request["url"], expected + "/rci/show/identification")
                self.assertEqual(request["headers"], {"X-NDMA-TKN": "test-token"})
                self.assertNotIn("ssl", request)

    def test_invalid_connection_address_is_rejected(self):
        for address, port in (
            ("https://", None),
            ("ssh://192.0.2.1", None),
            ("https://192.0.2.1?query=1", None),
            ("https://192.0.2.1", 0),
        ):
            with self.subTest(address=address, port=port):
                with self.assertRaises(KeeneticAddressError):
                    Router(SimpleNamespace(), host=address, port=port)

    async def test_certificate_fingerprint_is_used_for_api_and_backup(self):
        session = SimpleNamespace(
            request=Mock(return_value=Response(200, "application/json", "{}")),
            get=Mock(return_value=Response(403)),
        )
        router = Router(
            session, host="https://192.0.2.1", token="test-token",
            tls_fingerprint=":".join(["AB"] * 32),
        )
        await router.show_identification()
        request = session.request.call_args.kwargs
        self.assertEqual(request["ssl"].digest, b"\xab" * 32)
        self.assertFalse(request["allow_redirects"])

        aiofiles = SimpleNamespace(os=SimpleNamespace(makedirs=AsyncMock()))
        with patch.dict(Router.async_download_file.__globals__, {"aiofiles": aiofiles}):
            with self.assertRaises(KeeneticTokenRejected):
                await router.async_backup("backups", ["config"])
        self.assertIs(session.get.call_args.kwargs["ssl"], request["ssl"])

    def test_token_rejects_embedded_url_credentials(self):
        with self.assertRaises(KeeneticAddressError):
            Router(SimpleNamespace(), host="https://user@router.example", token="test-token")

    def test_fingerprint_must_be_sha256_and_require_https(self):
        for address, fingerprint in (
            ("http://192.0.2.1", "ab" * 32),
            ("https://192.0.2.1", "ab" * 20),
        ):
            with self.subTest(address=address):
                with self.assertRaises(KeeneticFingerprintError):
                    Router(SimpleNamespace(), host=address, tls_fingerprint=fingerprint)

    async def test_bad_identification_response_reports_http_metadata(self):
        for response, content_type in (
            (Response(200, "text/html; charset=utf-8", "private body"), "text/html; charset=utf-8"),
            (Response(403, "application/json", '{"mac":"private body"}'), "application/json"),
            (Response(200, body="private body"), "<missing>"),
            (Response(200, "application/json", "private body"), "application/json"),
            (Response(200, "application/json", "[]"), "application/json"),
        ):
            with self.subTest(status=response.status, content_type=content_type):
                session = SimpleNamespace(request=Mock(side_effect=[Response(), Response(), response]))
                router = Router(session, host="http://router")

                with self.assertRaises(KeeneticResponseError) as error:
                    await router.async_setup_obj()

                message = str(error.exception)
                self.assertIn("GET /rci/show/identification", message)
                self.assertIn(f"HTTP {response.status}, Content-Type: {content_type}", message)
                self.assertNotIn("private body", message)
                self.assertIsNone(error.exception.__context__)

    async def test_challenge_login_and_normal_setup(self):
        responses = [
            Response(401, headers={"X-NDM-Realm": "realm", "X-NDM-Challenge": "challenge"}),
            Response(),
        ]
        for payload in (
            {"mac": "00:11:22:33:44:55", "serial": "serial"},
            {"model": "Keenetic Giga", "hw_id": "KN-1011", "device": "Giga"},
            {"hostname": "router"},
            {},
            {"active": "router"},
            {},
        ):
            responses.extend([Response(), Response(200, "application/json", json.dumps(payload))])
        session = SimpleNamespace(request=Mock(side_effect=responses))
        router = Router(session, username="admin", password="secret", host="http://router")

        self.assertTrue(await router.async_setup_obj())

        self.assertEqual(router.mac, "00:11:22:33:44:55")
        self.assertEqual(router.serial_number, "serial")
        self.assertEqual(router.model, "Keenetic Giga")
        self.assertEqual(router.hw_type, "router")
        self.assertEqual(session.request.call_count, len(responses))
        auth_request = session.request.call_args_list[1].kwargs
        expected_hash = sha256(b"challenge" + md5(b"admin:realm:secret").hexdigest().encode()).hexdigest()
        self.assertEqual(auth_request["method"], "post")
        self.assertEqual(auth_request["url"], "http://router:80/auth")
        self.assertEqual(auth_request["json"], {"login": "admin", "password": expected_hash})

    async def test_token_setup_and_write_send_header_without_handshake(self):
        payloads = (
            {"mac": "00:11:22:33:44:55", "serial": "serial"},
            {"model": "Test", "hw_id": "KN-test", "device": "Test"},
            {"hostname": "router"},
            {},
            {"active": "router"},
            {},
            {"status": "ok"},
        )
        session = SimpleNamespace(request=Mock(side_effect=[
            Response(200, "application/json", json.dumps(payload)) for payload in payloads
        ]))
        router = Router(session, host="https://router", port=443, token="test-token")

        self.assertTrue(await router.async_setup_obj())
        self.assertEqual(await router.api("post", "/rci/", {}), {"status": "ok"})
        self.assertEqual(router.serial_number, "serial")
        self.assertEqual(session.request.call_count, len(payloads))
        for call in session.request.call_args_list:
            self.assertTrue(call.kwargs["url"].startswith("https://router:443/rci/"))
            self.assertEqual(call.kwargs["headers"], {"X-NDMA-TKN": "test-token"})
            self.assertFalse(call.kwargs["allow_redirects"])

    async def test_token_refusal_is_sanitized_and_does_not_retry(self):
        for status in (401, 403):
            with self.subTest(status=status):
                session = SimpleNamespace(request=Mock(return_value=Response(
                    status, "application/json", '"test-token"',
                    headers={
                        "Set-Cookie": "example-cookie",
                        "X-Detail": "0x1867 test-token",
                    },
                )))
                router = Router(session, host="https://router", token="test-token")
                with self.assertLogs(level="DEBUG") as records:
                    with self.assertRaisesRegex(KeeneticTokenRejected, str(status)) as error:
                        await router.async_setup_obj()
                output = str(error.exception) + "\n".join(records.output)
                self.assertNotIn("test-token", output)
                self.assertNotIn("example-cookie", output)
                self.assertIsNone(error.exception.__cause__)
                self.assertEqual(error.exception.status, status)
                self.assertIn("/rci/show/identification", str(error.exception))
                self.assertIn("0x1867", str(error.exception))
                session.request.assert_called_once()

    async def test_token_redirect_and_malformed_endpoint_cannot_forward_credentials(self):
        session = SimpleNamespace(request=Mock(return_value=Response(
            302, headers={"Location": "https://other.invalid/"}
        )))
        router = Router(session, host="https://router", token="test-token")
        with self.assertRaises(KeeneticResponseError):
            await router.api("get", "@other.invalid/")
        session.request.assert_not_called()
        with self.assertRaisesRegex(KeeneticResponseError, "302"):
            await router.show_identification()
        session.request.assert_called_once()
        self.assertFalse(session.request.call_args.kwargs["allow_redirects"])

    async def test_token_network_failures_are_reported_without_retry(self):
        for exc in (ClientError("connection refused"), asyncio.TimeoutError()):
            with self.subTest(error=type(exc)):
                session = SimpleNamespace(request=Mock(side_effect=exc))
                router = Router(session, host="https://router", token="test-token")
                with self.assertRaises(type(exc)):
                    await router.show_identification()
                session.request.assert_called_once()

    async def test_token_backup_stays_on_configured_router(self):
        session = SimpleNamespace(get=Mock(return_value=Response(403)))
        router = Router(session, host="https://router", port=443, token="test-token")
        aiofiles = SimpleNamespace(os=SimpleNamespace(makedirs=AsyncMock()))
        with patch.dict(Router.async_download_file.__globals__, {"aiofiles": aiofiles}):
            with self.assertRaises(KeeneticAuthError):
                await router.async_backup("backups", ["config"])
            session.get.assert_called_once_with(
                "https://router:443/ci/startup-config",
                timeout=180, headers={"X-NDMA-TKN": "test-token"}, allow_redirects=False,
            )

    def test_invalid_token_is_rejected_before_network_activity(self):
        for token in ("", "abc\r\ndef"):
            with self.subTest(token=repr(token)):
                with self.assertRaisesRegex(KeeneticTokenFormatError, "format"):
                    Router(SimpleNamespace(), token=token)

    async def test_legacy_challenge_missing_or_rejected_fails_safely(self):
        for responses in (
            [Response(401, headers={"WWW-Authenticate": "x-ndw4-interactive"})],
            [
                Response(401, headers={"X-NDM-Realm": "realm", "X-NDM-Challenge": "challenge"}),
                Response(401, headers={"Set-Cookie": "example-cookie"}),
            ],
        ):
            with self.subTest(responses=len(responses)):
                session = SimpleNamespace(request=Mock(side_effect=responses))
                router = Router(session, password="example-password", host="http://router")
                with self.assertLogs(level="DEBUG") as records:
                    with self.assertRaises(KeeneticAuthError) as error:
                        await router.show_identification()
                self.assertEqual(session.request.call_count, len(responses))
                digest = md5(b"admin:realm:example-password").hexdigest()
                login_hash = sha256(f"challenge{digest}".encode()).hexdigest()
                output = str(error.exception) + "\n".join(records.output)
                for secret in ("example-password", "example-cookie", login_hash):
                    self.assertNotIn(secret, output)

    async def test_password_challenge_is_serialized(self):
        in_request = False

        async def request(method, endpoint, json=None, **kwargs):
            nonlocal in_request
            self.assertFalse(in_request)
            in_request = True
            try:
                await asyncio.sleep(0)
                if method == "get":
                    return Response(401, headers={
                        "X-NDM-Realm": "realm", "X-NDM-Challenge": "challenge"
                    })
                return Response()
            finally:
                in_request = False

        router = Router(SimpleNamespace(), host="http://router")
        router.reguest_api = AsyncMock(side_effect=request)

        self.assertEqual(await asyncio.gather(router.auth(), router.auth()), [True, True])
        self.assertEqual(
            [call.args[0] for call in router.reguest_api.call_args_list],
            ["get", "post", "get", "post"],
        )
