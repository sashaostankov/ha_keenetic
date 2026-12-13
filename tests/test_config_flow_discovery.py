"""SSDP and manual config-flow regressions without a Home Assistant install."""

from __future__ import annotations

import ast
import asyncio
import logging
from ipaddress import ip_address
from pathlib import Path
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase
from unittest.mock import AsyncMock, Mock, patch

from test_router_response import (
    ClientError, KeeneticAddressError, KeeneticAuthError, KeeneticFingerprintError,
    KeeneticTokenFormatError, KeeneticTokenRejected, parse_router_address,
)


CONFIG_FLOW = (
    Path(__file__).resolve().parents[1]
    / "custom_components"
    / "ha_keenetic"
    / "config_flow.py"
)
CONF_HOST = "host"
CONF_PASSWORD = "password"
CONF_PORT = "port"
CONF_ROUTER_SERIAL = "router_serial"
CONF_SSL = "ssl"
CONF_USERNAME = "username"
CONF_AUTH_METHOD = "auth_method"
CONF_API_TOKEN = "api_token"
CONF_VERIFY_SSL = "verify_ssl"


class _VoluptuousStub:
    """Keep form construction observable without importing voluptuous."""

    @staticmethod
    def Required(key: str, default: object = None, description: dict | None = None) -> str:
        return key

    Optional = Required

    @staticmethod
    def Schema(fields: dict) -> dict:
        return fields


def _load_flow_code() -> dict:
    """Run production helpers and methods with only their HA boundaries stubbed."""
    tree = ast.parse(CONFIG_FLOW.read_text(encoding="utf-8"))
    helpers = [
        node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name in {
            "_host_from_address",
            "_matches_authenticated_router",
            "_same_serial",
            "_update_discovered_host",
            "_connection_schema",
            "_credentials_schema",
            "_connection_data",
            "_legacy_unique_id",
            "_validate_connection",
        }
    ]
    config_flow = next(
        node
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name == "ConfigFlow"
    )
    methods = [
        node
        for node in config_flow.body
        if isinstance(node, ast.AsyncFunctionDef)
        and node.name in {
            "async_step_ssdp", "async_step_user", "async_step_reauth_confirm"
        }
    ]
    options_flow = next(
        node for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name == "OptionsFlow"
    )
    methods += [
        node for node in options_flow.body
        if isinstance(node, ast.AsyncFunctionDef)
        and node.name in {"async_step_configure_connection", "async_step_save"}
    ]
    namespace = {
        "ip_address": ip_address,
        "parse_router_address": parse_router_address,
        "vol": _VoluptuousStub,
        "cv": SimpleNamespace(string=str),
        "config_entries": SimpleNamespace(SOURCE_SSDP="ssdp", ConfigFlowResult=dict),
        "format_mac": lambda address: address,
        "get_api": AsyncMock(),
        "_LOGGER": logging.getLogger(__name__),
        "asyncio": asyncio,
        "ClientError": ClientError,
        "ClientConnectorCertificateError": type("ClientConnectorCertificateError", (ClientError,), {}),
        "ServerFingerprintMismatch": type("ServerFingerprintMismatch", (ClientError,), {}),
        "KeeneticAddressError": KeeneticAddressError,
        "KeeneticFingerprintError": KeeneticFingerprintError,
        "KeeneticAuthError": KeeneticAuthError,
        "KeeneticTokenFormatError": KeeneticTokenFormatError,
        "KeeneticTokenRejected": KeeneticTokenRejected,
        "Router": object,
        "Any": object,
        "SelectSelector": lambda config: config,
        "SelectSelectorConfig": dict,
        "TextSelector": lambda config: config,
        "TextSelectorConfig": dict,
        "TextSelectorType": SimpleNamespace(PASSWORD="password"),
        "AUTH_PASSWORD": "password",
        "AUTH_TOKEN": "token",
        "CONF_API_TOKEN": CONF_API_TOKEN,
        "CONF_AUTH_METHOD": CONF_AUTH_METHOD,
        "CONF_VERIFY_SSL": CONF_VERIFY_SSL,
        "CONF_TLS_FINGERPRINT": "tls_fingerprint",
        "CONF_HOST": CONF_HOST,
        "CONF_PASSWORD": CONF_PASSWORD,
        "CONF_PORT": CONF_PORT,
        "CONF_ROUTER_SERIAL": CONF_ROUTER_SERIAL,
        "CONF_SSL": CONF_SSL,
        "CONF_USERNAME": CONF_USERNAME,
        "FlowResult": dict,
        "SsdpServiceInfo": object,
    }
    extracted = ast.Module(body=helpers + methods, type_ignores=[])
    exec(compile(ast.fix_missing_locations(extracted), str(CONFIG_FLOW), "exec"), namespace)
    return namespace


class _FakeFlow:
    def __init__(self, entries: list[SimpleNamespace] | None = None, source: str = "ssdp"):
        self.entries = entries or []
        self.source = source
        self.unique_id = None
        self.hass = SimpleNamespace(
            config_entries=SimpleNamespace(async_update_entry=Mock())
        )
        self.handle_without_id = AsyncMock()
        self.async_step_init = AsyncMock(return_value={"type": "menu"})
        self.async_update_reload_and_abort = Mock(return_value={"type": "abort"})
        self.hass.config_entries.async_schedule_reload = Mock()

    def _get_reauth_entry(self):
        return self.entries[0]

    async def async_set_unique_id(self, unique_id: str) -> None:
        self.unique_id = unique_id

    def _abort_if_unique_id_configured(self) -> None:
        # The tests below use an existing legacy ID, not an identical SSDP ID.
        assert all(entry.unique_id != self.unique_id for entry in self.entries)

    def _async_current_entries(self) -> list[SimpleNamespace]:
        return self.entries

    async def _async_handle_discovery_without_unique_id(self) -> None:
        await self.handle_without_id()

    @staticmethod
    def async_abort(*, reason: str) -> dict:
        return {"type": "abort", "reason": reason}

    @staticmethod
    def async_show_form(*, step_id: str, data_schema: dict, **kwargs) -> dict:
        return {"type": "form", "step_id": step_id, "data_schema": data_schema, **kwargs}

    @staticmethod
    def async_create_entry(*, title: str, data: dict) -> dict:
        return {"type": "create_entry", "title": title, "data": data}


def _discovery(host: str = "192.0.2.20", serial: str = "SERIAL-123"):
    return SimpleNamespace(
        ssdp_location=f"http://{host}:80/description.xml",
        upnp={
            "manufacturer": "Keenetic",
            "serialNumber": serial,
            "friendlyName": "Keenetic Test",
        },
    )


def _router(serial: str = "SERIAL-123"):
    return SimpleNamespace(
        mac="aa:bb:cc:dd:ee:ff",
        serial_number=serial,
        vendor="Keenetic",
        model="Test",
        name_device="Router",
    )


def _user_data(host: str = "http://192.0.2.20") -> dict:
    return {
        CONF_USERNAME: "admin",
        CONF_PASSWORD: "password",
        CONF_HOST: host,
        CONF_PORT: 80,
        CONF_SSL: False,
    }


class DiscoveryFlowTests(IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.code = _load_flow_code()
        self.code["get_api"].return_value = _router()

    def _flow(self, **kwargs):
        flow = _FakeFlow(**kwargs)
        flow.async_step_user = self.code["async_step_user"].__get__(flow)
        return flow

    async def test_new_ssdp_flow_preserves_discovery_unique_id_after_credentials(self):
        flow = self._flow()

        form = await self.code["async_step_ssdp"](flow, _discovery())
        created = await self.code["async_step_user"](flow, _user_data())

        self.assertEqual(form["type"], "form")
        self.assertEqual(form["step_id"], "user")
        self.assertEqual(flow.unique_id, "SERIAL-123")
        self.assertEqual(created["type"], "create_entry")
        self.assertEqual(
            created["data"], {**_user_data(), CONF_ROUTER_SERIAL: "SERIAL-123"}
        )
        flow.hass.config_entries.async_update_entry.assert_not_called()

    async def test_legacy_entry_at_same_host_aborts_before_credentials(self):
        existing = SimpleNamespace(
            unique_id="Keenetic Router aabbccddeeff",
            data=_user_data("http://192.0.2.20"),
        )
        flow = self._flow(entries=[existing])

        result = await self.code["async_step_ssdp"](flow, _discovery())

        self.assertEqual(result, {"type": "abort", "reason": "already_configured"})
        self.assertEqual(flow.unique_id, "SERIAL-123")
        self.code["get_api"].assert_not_awaited()
        flow.hass.config_entries.async_update_entry.assert_not_called()

    async def test_authenticated_legacy_entry_at_new_host_updates_without_duplicate(self):
        old_data = _user_data("http://192.0.2.10")
        existing = SimpleNamespace(
            unique_id="Keenetic Router aabbccddeeff", data=old_data
        )
        flow = self._flow(entries=[existing])
        new_data = _user_data("http://192.0.2.20")

        form = await self.code["async_step_ssdp"](flow, _discovery())
        result = await self.code["async_step_user"](flow, new_data)

        self.assertEqual(form["type"], "form")
        self.assertEqual(result, {"type": "abort", "reason": "already_configured"})
        self.assertEqual(existing.unique_id, "Keenetic Router aabbccddeeff")
        flow.hass.config_entries.async_update_entry.assert_called_once_with(
            existing, data={**new_data, CONF_ROUTER_SERIAL: "SERIAL-123"}
        )

    async def test_stored_serial_updates_https_host_without_duplicate(self):
        old_data = {
            **_user_data("https://192.0.2.10"),
            CONF_PORT: 443,
            CONF_SSL: True,
            CONF_ROUTER_SERIAL: "serial-123",
        }
        existing = SimpleNamespace(
            unique_id="Keenetic Router aabbccddeeff",
            data=old_data,
        )
        flow = self._flow(entries=[existing])

        result = await self.code["async_step_ssdp"](flow, _discovery())

        self.assertEqual(result, {"type": "abort", "reason": "already_configured"})
        self.assertEqual(flow.unique_id, "SERIAL-123")
        self.assertEqual(existing.unique_id, "Keenetic Router aabbccddeeff")
        flow.hass.config_entries.async_update_entry.assert_called_once_with(
            existing,
            data={**old_data, CONF_HOST: "https://192.0.2.20"},
        )

    async def test_stored_serial_at_same_host_does_not_update(self):
        existing = SimpleNamespace(
            unique_id="Keenetic Router aabbccddeeff",
            data={
                **_user_data("https://192.0.2.20"),
                CONF_PORT: 443,
                CONF_SSL: True,
                CONF_ROUTER_SERIAL: "serial-123",
            },
        )
        flow = self._flow(entries=[existing])

        result = await self.code["async_step_ssdp"](flow, _discovery())

        self.assertEqual(result, {"type": "abort", "reason": "already_configured"})
        flow.hass.config_entries.async_update_entry.assert_not_called()

    async def test_udn_without_serial_aborts_at_existing_host(self):
        """An existing entry still matches by host if SSDP omits its serial."""
        existing = SimpleNamespace(
            unique_id="Keenetic Router aabbccddeeff",
            data={**_user_data(), CONF_ROUTER_SERIAL: "SERIAL-123"},
        )
        flow = self._flow(entries=[existing])
        discovery = _discovery(serial="")
        discovery.upnp["UDN"] = "uuid:router-123"

        result = await self.code["async_step_ssdp"](flow, discovery)

        self.assertEqual(result, {"type": "abort", "reason": "already_configured"})
        self.assertEqual(flow.unique_id, "uuid:router-123")
        flow.hass.config_entries.async_update_entry.assert_not_called()

    async def test_changed_host_cannot_claim_discovered_routers_id(self):
        """An edited SSDP form must not bind another router to the SSDP ID."""
        self.code["get_api"].return_value = _router(serial="OTHER-ROUTER")
        flow = self._flow()

        await self.code["async_step_ssdp"](flow, _discovery())
        result = await self.code["async_step_user"](
            flow, _user_data("http://192.0.2.99")
        )

        self.assertEqual(result["type"], "form")
        self.assertEqual(result["step_id"], "user")
        self.assertEqual(result["errors"], {"base": "cannot_connect"})
        self.assertEqual(flow.unique_id, "SERIAL-123")
        flow.hass.config_entries.async_update_entry.assert_not_called()

    async def test_changed_host_preserves_embedded_port_and_path(self):
        old_data = {
            **_user_data("https://192.0.2.10:8443/router"),
            CONF_PORT: 8443,
            CONF_SSL: True,
            CONF_ROUTER_SERIAL: "serial-123",
        }
        existing = SimpleNamespace(
            unique_id="Keenetic Router aabbccddeeff", data=old_data
        )
        flow = self._flow(entries=[existing])

        result = await self.code["async_step_ssdp"](flow, _discovery())

        self.assertEqual(result, {"type": "abort", "reason": "already_configured"})
        flow.hass.config_entries.async_update_entry.assert_called_once_with(
            existing,
            data={**old_data, CONF_HOST: "https://192.0.2.20:8443/router"},
        )

    async def test_ssdp_id_updates_https_host_without_changing_id(self):
        old_data = {
            **_user_data("https://192.0.2.10"),
            CONF_PORT: 443,
            CONF_SSL: True,
        }
        existing = SimpleNamespace(unique_id="SERIAL-123", data=old_data)
        flow = self._flow(entries=[existing])

        result = await self.code["async_step_ssdp"](flow, _discovery())

        self.assertEqual(result, {"type": "abort", "reason": "already_configured"})
        self.assertEqual(existing.unique_id, "SERIAL-123")
        flow.hass.config_entries.async_update_entry.assert_called_once_with(
            existing,
            data={**old_data, CONF_HOST: "https://192.0.2.20"},
        )

    async def test_manual_duplicate_aborts_without_changing_existing_entry(self):
        old_data = _user_data("http://192.0.2.10")
        existing = SimpleNamespace(
            unique_id="Keenetic Router aabbccddeeff", data=old_data
        )
        flow = self._flow(entries=[existing], source="user")

        result = await self.code["async_step_user"](
            flow, _user_data("http://192.0.2.20")
        )

        self.assertEqual(result, {"type": "abort", "reason": "already_configured"})
        self.assertEqual(existing.data, old_data)
        flow.hass.config_entries.async_update_entry.assert_not_called()

    async def test_legacy_unbracketed_ipv6_is_repaired_without_changing_identity(self):
        address = "fd90:638:4125:0:52ff:20ff:feed:e023"
        for unique_id in ("SERIAL-123", "Keenetic Router aabbccddeeff"):
            with self.subTest(unique_id=unique_id):
                old_data = {
                    **_user_data(f"http://{address}"),
                    CONF_ROUTER_SERIAL: "SERIAL-123",
                }
                existing = SimpleNamespace(unique_id=unique_id, data=old_data)
                flow = self._flow(entries=[existing])

                result = await self.code["async_step_ssdp"](
                    flow, _discovery(f"[{address}]")
                )

                self.assertEqual(result, {"type": "abort", "reason": "already_configured"})
                self.assertEqual(existing.unique_id, unique_id)
                flow.hass.config_entries.async_update_entry.assert_called_once_with(
                    existing, data={**old_data, CONF_HOST: f"http://[{address}]"}
                )

    async def test_legacy_ipv6_matching_by_host_does_not_create_duplicate(self):
        address = "fd90:638:4125:0:52ff:20ff:feed:e023"
        existing = SimpleNamespace(
            unique_id="Keenetic Router aabbccddeeff",
            data=_user_data(f"http://{address}"),
        )
        flow = self._flow(entries=[existing])

        result = await self.code["async_step_ssdp"](
            flow, _discovery(f"[{address}]")
        )

        self.assertEqual(result, {"type": "abort", "reason": "already_configured"})
        self.code["get_api"].assert_not_awaited()

    async def test_legacy_ipv6_repair_keeps_https_userinfo_and_path(self):
        old_data = {
            **_user_data("https://user:password@2001:db8::10/router?mode=1#status"),
            CONF_PORT: 8443,
            CONF_SSL: True,
            CONF_ROUTER_SERIAL: "SERIAL-123",
        }
        existing = SimpleNamespace(unique_id="SERIAL-123", data=old_data)
        flow = self._flow(entries=[existing])

        result = await self.code["async_step_ssdp"](
            flow, _discovery("[2001:db8::20]")
        )

        self.assertEqual(result, {"type": "abort", "reason": "already_configured"})
        flow.hass.config_entries.async_update_entry.assert_called_once_with(
            existing,
            data={**old_data, CONF_HOST: "https://user:password@[2001:db8::20]/router?mode=1#status"},
        )

    async def test_ssdp_keeps_configured_ip_family(self):
        for old_host, discovered_host in (
            ("192.0.2.10", "[2001:db8::10]"),
            ("[2001:db8::10]", "192.0.2.10"),
        ):
            for unique_id in ("SERIAL-123", "Keenetic Router aabbccddeeff"):
                with self.subTest(old_host=old_host, unique_id=unique_id):
                    existing = SimpleNamespace(
                        unique_id=unique_id,
                        data={**_user_data(f"http://{old_host}"), CONF_ROUTER_SERIAL: "SERIAL-123"},
                    )
                    flow = self._flow(entries=[existing])

                    result = await self.code["async_step_ssdp"](
                        flow, _discovery(discovered_host)
                    )

                    self.assertEqual(result, {"type": "abort", "reason": "already_configured"})
                    flow.hass.config_entries.async_update_entry.assert_not_called()

    async def test_equivalent_ipv6_spellings_match_legacy_host(self):
        existing = SimpleNamespace(
            unique_id="Keenetic Router aabbccddeeff",
            data=_user_data("http://[2001:0DB8:0000:0000:0000:0000:0000:0010]"),
        )
        flow = self._flow(entries=[existing])

        result = await self.code["async_step_ssdp"](
            flow, _discovery("[2001:db8::10]")
        )

        self.assertEqual(result, {"type": "abort", "reason": "already_configured"})
        flow.hass.config_entries.async_update_entry.assert_not_called()

    async def test_invalid_saved_address_does_not_crash_discovery(self):
        for address in ("http://[2001:db8::10", "http://192.0.2.10:invalid", "http://192.0.2.10:99999"):
            with self.subTest(address=address):
                existing = SimpleNamespace(
                    unique_id="SERIAL-123", data=_user_data(address)
                )
                flow = self._flow(entries=[existing])

                result = await self.code["async_step_ssdp"](flow, _discovery())

                self.assertEqual(result, {"type": "abort", "reason": "already_configured"})
                flow.hass.config_entries.async_update_entry.assert_not_called()

    async def test_invalid_unrelated_entry_does_not_block_discovery(self):
        existing = SimpleNamespace(
            unique_id="OTHER-ROUTER", data=_user_data("http://[broken")
        )
        flow = self._flow(entries=[existing])

        result = await self.code["async_step_ssdp"](flow, _discovery())

        self.assertEqual(result["type"], "form")
        flow.hass.config_entries.async_update_entry.assert_not_called()

    async def test_changed_ipv6_host_preserves_embedded_port(self):
        old_data = _user_data("https://[2001:db8::10]:8443/router")
        existing = SimpleNamespace(unique_id="SERIAL-123", data=old_data)
        flow = self._flow(entries=[existing])

        result = await self.code["async_step_ssdp"](
            flow, _discovery("[2001:db8::20]")
        )

        self.assertEqual(result, {"type": "abort", "reason": "already_configured"})
        flow.hass.config_entries.async_update_entry.assert_called_once_with(
            existing, data={**old_data, CONF_HOST: "https://[2001:db8::20]:8443/router"}
        )

    async def test_new_ipv6_discovery_form_uses_bracketed_host(self):
        flow = self._flow()
        with patch.object(
            _VoluptuousStub, "Required", side_effect=_VoluptuousStub.Required
        ) as required:
            result = await self.code["async_step_ssdp"](
                flow, _discovery("[2001:db8::10]")
            )

        self.assertEqual(result["type"], "form")
        required.assert_any_call(CONF_HOST, default="http://[2001:db8::10]")

    async def test_invalid_ssdp_location_aborts_without_exception(self):
        for location in ("http://[broken", "http://192.0.2.20:bad/description.xml"):
            with self.subTest(location=location):
                flow = self._flow()
                discovery = _discovery()
                discovery.ssdp_location = location

                result = await self.code["async_step_ssdp"](flow, discovery)

                self.assertEqual(result, {"type": "abort", "reason": "no_host"})

    async def test_ipv4_advertisement_repairs_legacy_ipv6_without_switching_family(self):
        old_data = _user_data("http://2001:db8::10")
        existing = SimpleNamespace(unique_id="SERIAL-123", data=old_data)
        flow = self._flow(entries=[existing])

        result = await self.code["async_step_ssdp"](flow, _discovery())

        self.assertEqual(result, {"type": "abort", "reason": "already_configured"})
        flow.hass.config_entries.async_update_entry.assert_called_once_with(
            existing, data={**old_data, CONF_HOST: "http://[2001:db8::10]"}
        )

    def test_bare_ipv6_and_dns_hosts_are_normalized(self):
        for address, expected in (
            ("2001:0DB8:0:0:0:0:0:10", "2001:db8::10"),
            ("https://[fe80::10%25eth0]:8443/router", "fe80::10%25eth0"),
            ("ROUTER.EXAMPLE.:8443", "router.example"),
        ):
            with self.subTest(address=address):
                self.assertEqual(self.code["_host_from_address"](address), expected)

    async def test_token_setup_saves_trimmed_token_without_password(self):
        flow = self._flow(source="user")
        user_input = {
            **_user_data(), CONF_AUTH_METHOD: "token", CONF_API_TOKEN: " test-token ",
        }
        created = await flow.async_step_user(user_input)
        self.assertEqual(created["type"], "create_entry")
        self.assertEqual(created["data"][CONF_API_TOKEN], "test-token")
        self.assertNotIn(CONF_PASSWORD, created["data"])
        self.assertNotIn(CONF_USERNAME, created["data"])
        self.assertNotIn(CONF_PASSWORD, self.code["get_api"].call_args.args[1])

    async def test_token_host_without_scheme_defaults_to_https(self):
        flow = self._flow(source="user")
        created = await flow.async_step_user({
            CONF_HOST: "router.example", CONF_AUTH_METHOD: "token",
            CONF_API_TOKEN: "test-token",
        })
        self.assertEqual(created["data"][CONF_HOST], "https://router.example")
        self.assertNotIn(CONF_PORT, created["data"])

    async def test_token_setup_without_token_does_not_connect(self):
        flow = self._flow(source="user")
        form = await flow.async_step_user({**_user_data(), CONF_AUTH_METHOD: "token"})
        self.assertEqual(form["errors"], {"base": "invalid_token"})
        self.code["get_api"].assert_not_awaited()

    async def test_connection_errors_are_translated_without_showing_secrets(self):
        for error, key in (
            (KeeneticAuthError("test-token"), "invalid_auth"),
            (KeeneticTokenFormatError("test-token"), "invalid_token"),
            (KeeneticTokenRejected(401, "/rci/show/identification"), "token_unauthorized"),
            (KeeneticTokenRejected(403, "/rci/show/system"), "token_forbidden"),
            (ClientError("test-token"), "cannot_connect"),
            (KeeneticAddressError("test-token"), "invalid_address"),
            (KeeneticFingerprintError("test-token"), "invalid_fingerprint"),
            (self.code["ClientConnectorCertificateError"]("test-token"), "invalid_certificate"),
            (self.code["ServerFingerprintMismatch"]("test-token"), "invalid_certificate"),
            (asyncio.TimeoutError(), "cannot_connect"),
            (ValueError("test-token"), "unknown"),
        ):
            with self.subTest(key=key):
                self.code["get_api"].side_effect = error
                flow = self._flow(source="user")
                form = await flow.async_step_user({
                    **_user_data(), CONF_AUTH_METHOD: "token", CONF_API_TOKEN: "test-token",
                })
                self.assertEqual(form["errors"], {"base": key})
                self.assertNotIn("test-token", repr(form))

    async def test_options_switch_to_password_and_save_removes_old_token(self):
        saved = {
            CONF_HOST: "http://192.0.2.20", CONF_PORT: 80, CONF_AUTH_METHOD: "token",
            CONF_API_TOKEN: "old-test-token", CONF_ROUTER_SERIAL: "SERIAL-123",
        }
        flow = self._flow()
        flow.config_entry = SimpleNamespace(data=saved, entry_id="test", update_listeners=[])
        flow._data = dict(saved)
        flow._options = {"scan_interval": 30}
        result = await self.code["async_step_configure_connection"](
            flow, {**_user_data(), CONF_AUTH_METHOD: "password"},
        )
        self.assertEqual(result["type"], "menu")
        flow.hass.config_entries.async_update_entry.assert_not_called()
        result = await self.code["async_step_save"](flow)
        self.assertEqual(result["data"], {"scan_interval": 30})
        updated = flow.hass.config_entries.async_update_entry.call_args.kwargs["data"]
        self.assertEqual(updated[CONF_PASSWORD], "password")
        self.assertEqual(updated[CONF_ROUTER_SERIAL], "SERIAL-123")
        self.assertNotIn(CONF_API_TOKEN, updated)

    async def test_options_can_clear_previous_port_and_certificate_fingerprint(self):
        flow = self._flow()
        flow._data = {
            CONF_HOST: "https://192.0.2.20", CONF_PORT: 8443, "tls_fingerprint": "ab" * 32,
        }
        await self.code["async_step_configure_connection"](
            flow, {CONF_HOST: "https://192.0.2.20", CONF_VERIFY_SSL: True},
        )
        self.assertNotIn(CONF_PORT, flow._data)
        self.assertNotIn("tls_fingerprint", flow._data)

    async def test_reauth_switches_old_entry_to_token_at_original_address(self):
        entry = SimpleNamespace(
            data={**_user_data(), CONF_ROUTER_SERIAL: "SERIAL-123"},
            unique_id="Keenetic Router aabbccddeeff",
            update_listeners=[],
        )
        flow = self._flow(entries=[entry], source="reauth")
        form = await self.code["async_step_reauth_confirm"](flow)
        self.assertEqual(form["step_id"], "reauth_confirm")
        self.assertNotIn(CONF_HOST, form["data_schema"])
        await self.code["async_step_reauth_confirm"](
            flow, {CONF_AUTH_METHOD: "token", CONF_API_TOKEN: "new-test-token"},
        )
        updated = flow.async_update_reload_and_abort.call_args.kwargs["data"]
        self.assertEqual(updated[CONF_HOST], entry.data[CONF_HOST])
        self.assertEqual(updated[CONF_API_TOKEN], "new-test-token")
        self.assertNotIn(CONF_PASSWORD, updated)
        self.assertIs(flow.async_update_reload_and_abort.call_args.args[0], entry)

    async def test_reauth_refuses_a_different_router(self):
        entry = SimpleNamespace(data={**_user_data(), CONF_ROUTER_SERIAL: "SERIAL-123"})
        flow = self._flow(entries=[entry], source="reauth")
        self.code["get_api"].return_value = _router(serial="OTHER-ROUTER")

        result = await self.code["async_step_reauth_confirm"](
            flow, {CONF_AUTH_METHOD: "token", CONF_API_TOKEN: "new-test-token"},
        )

        self.assertEqual(result, {"type": "abort", "reason": "wrong_router"})
        flow.async_update_reload_and_abort.assert_not_called()

    async def test_discovery_does_not_send_saved_token_to_new_address(self):
        entry = SimpleNamespace(
            unique_id="SERIAL-123",
            data={
                CONF_HOST: "https://192.0.2.10", CONF_AUTH_METHOD: "token",
                CONF_API_TOKEN: "test-token",
            },
        )
        flow = self._flow(entries=[entry])
        result = await self.code["async_step_ssdp"](flow, _discovery())

        self.assertEqual(result, {"type": "abort", "reason": "already_configured"})
        flow.hass.config_entries.async_update_entry.assert_not_called()
        self.code["get_api"].assert_not_awaited()
