"""Verify how saved config entries construct and own their HTTP sessions."""

import ast
from pathlib import Path
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase
from unittest.mock import AsyncMock, Mock

from test_router_response import KeeneticAuthError


class ConnectionSetupTests(IsolatedAsyncioTestCase):
    def setUp(self):
        path = Path(__file__).resolve().parents[1] / "custom_components/ha_keenetic/__init__.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        future_import, factory = (
            next(node for node in tree.body if isinstance(node, ast.ImportFrom)),
            next(node for node in tree.body if isinstance(node, ast.AsyncFunctionDef)
                 and node.name == "get_api"),
        )
        self.setup = AsyncMock()
        self.router = Mock(return_value=SimpleNamespace(async_setup_obj=self.setup))
        self.session = SimpleNamespace(detach=Mock())
        self.session_factory = Mock(return_value=self.session)
        namespace = {
            "KeeneticAuthError": KeeneticAuthError,
            "Router": self.router,
            "aiohttp_client": SimpleNamespace(async_create_clientsession=self.session_factory),
            "ClientTimeout": dict,
            "CookieJar": dict,
            "DummyCookieJar": Mock(return_value="no cookies"),
            "REQUEST_TIMEOUT": 30,
            "AUTH_PASSWORD": "password",
            "AUTH_TOKEN": "token",
            "CONF_API_TOKEN": "api_token",
            "CONF_AUTH_METHOD": "auth_method",
            "CONF_HOST": "host",
            "CONF_PORT": "port",
            "CONF_USERNAME": "username",
            "CONF_PASSWORD": "password",
            "CONF_SSL": "ssl",
            "CONF_VERIFY_SSL": "verify_ssl",
            "CONF_TLS_FINGERPRINT": "tls_fingerprint",
        }
        exec(compile(ast.Module(body=[future_import, factory], type_ignores=[]),
                     str(path), "exec"), namespace)
        self.get_api = namespace["get_api"]

    async def test_old_config_entry_loads_without_migration(self):
        entry = SimpleNamespace(async_on_unload=Mock())
        data = {
            "host": "https://router", "port": 443, "ssl": False,
            "username": "legacy-user", "password": "example-password",
        }

        await self.get_api(object(), data, entry=entry)

        self.assertIsNone(self.router.call_args.kwargs["token"])
        self.assertEqual(self.router.call_args.kwargs["username"], "legacy-user")
        self.assertEqual(self.router.call_args.kwargs["password"], "example-password")
        self.assertFalse(self.session_factory.call_args.kwargs["verify_ssl"])
        entry.async_on_unload.assert_called_once_with(self.session.detach)
        self.session.detach.assert_not_called()

    async def test_token_config_entry_loads_with_tls_verification_by_default(self):
        data = {
            "host": "https://router", "port": 443, "ssl": False,
            "auth_method": "token", "api_token": "test-token",
        }

        await self.get_api(object(), data)

        self.assertEqual(self.router.call_args.kwargs["token"], "test-token")
        self.assertTrue(self.session_factory.call_args.kwargs["verify_ssl"])
        self.assertEqual(self.session_factory.call_args.kwargs["cookie_jar"], "no cookies")
        self.session.detach.assert_called_once()

    async def test_failed_setup_detaches_session(self):
        self.setup.side_effect = KeeneticAuthError("HTTP 401")
        entry = SimpleNamespace(async_on_unload=Mock())

        with self.assertRaises(KeeneticAuthError):
            await self.get_api(object(), {"host": "https://router", "port": 443}, entry=entry)

        self.session.detach.assert_called_once()
        entry.async_on_unload.assert_not_called()

    async def test_https_ip_can_use_default_port_and_certificate_fingerprint(self):
        await self.get_api(object(), {
            "host": "https://192.0.2.1",
            "tls_fingerprint": "ab" * 32,
        })

        self.assertIsNone(self.router.call_args.kwargs["port"])
        self.assertEqual(self.router.call_args.kwargs["tls_fingerprint"], "ab" * 32)
        self.assertTrue(self.session_factory.call_args.kwargs["verify_ssl"])

    async def test_null_token_never_falls_back_to_password(self):
        with self.assertRaises(KeeneticAuthError):
            await self.get_api(object(), {"auth_method": "token", "api_token": None})
        self.session_factory.assert_not_called()
