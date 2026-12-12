"""Verify RCI DNS reads and the Home Assistant action without HA in CI."""

import ast
import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock

from test_router_response import (
    ClientError,
    KeeneticResponseError,
    KeeneticTokenRejected,
    Response,
    Router,
    router_code,
)

KeeneticDNSInputError = router_code["KeeneticDNSInputError"]
KeeneticDNSPersistError = router_code["KeeneticDNSPersistError"]


class DNSReadTests(unittest.IsolatedAsyncioTestCase):
    async def test_reads_only_static_records_using_the_saved_token(self):
        for records in (
            [],
            [
                {"domain": "nas.example", "address": "192.0.2.2", "internal": True},
                {"domain": "nas.example", "address": "2001:db8::2"},
            ],
        ):
            with self.subTest(records=records):
                session = SimpleNamespace(request=Mock(return_value=Response(
                    200, "application/json", json.dumps(records)
                )))
                router = Router(session, host="https://router.example", token="test-token")

                self.assertEqual(await router.list_dns_records(), [
                    {"domain": record["domain"], "address": record["address"]}
                    for record in records
                ])
                session.request.assert_called_once_with(
                    method="get", url="https://router.example:443/rci/ip/host", json=None,
                    headers={"X-NDMA-TKN": "test-token"}, allow_redirects=False,
                )

    async def test_rejects_bad_responses_instead_of_returning_an_empty_list(self):
        for response in (
            Response(200, "application/json", "{"),
            Response(200, "application/javascript", "invalid-js"),
            Response(200, "application/json", "{}"),
            Response(500, "text/html", "<html>error</html>"),
            Response(200, "application/json", "[null]"),
            Response(200, "application/json", '[{"address":"192.0.2.2"}]'),
            Response(200, "application/json", '[{"domain":"x","address":"bad"}]'),
        ):
            with self.subTest(status=response.status, body=response.body):
                router = Router(SimpleNamespace(request=Mock(return_value=response)),
                                token="test-token")
                with self.assertRaises(KeeneticResponseError):
                    await router.list_dns_records()

    async def test_preserves_refused_token_error(self):
        session = SimpleNamespace(request=Mock(return_value=Response(403)))
        router = Router(session, token="test-token")
        with self.assertRaises(KeeneticTokenRejected):
            await router.list_dns_records()
        session.request.assert_called_once()


class ServiceError(Exception):
    def __init__(self, *, translation_domain, translation_key):
        super().__init__(translation_key)


class DNSWriteTests(unittest.IsolatedAsyncioTestCase):
    async def test_writes_once_then_saves_using_the_same_token(self):
        response = '{"status":[{"status":"message"}]}'
        for operation, arguments, command in (
            ("create_dns_record", ("Test.Example.", "192.0.2.2"),
             "ip host test.example 192.0.2.2"),
            ("delete_dns_record", ("test.example",), "no ip host test.example"),
            ("delete_dns_record", ("test.example", "192.0.2.2"),
             "no ip host test.example 192.0.2.2"),
        ):
            with self.subTest(operation=operation, arguments=arguments):
                request = Mock(return_value=Response(200, "application/json", response))
                router = Router(SimpleNamespace(request=request), token="test-token")
                await getattr(router, operation)(*arguments)
                self.assertEqual(
                    [call.kwargs["json"] for call in request.call_args_list],
                    [command, "system configuration save"],
                )
                for call in request.call_args_list:
                    self.assertEqual(call.kwargs["method"], "post")
                    self.assertTrue(call.kwargs["url"].endswith("/rci/parse"))
                    self.assertEqual(call.kwargs["headers"], {"X-NDMA-TKN": "test-token"})

    async def test_invalid_cli_arguments_are_rejected_before_io(self):
        request = Mock()
        router = Router(SimpleNamespace(request=request), token="test-token")
        for operation, arguments, field in (
            (router.create_dns_record, ("bad name", "192.0.2.2"), "domain"),
            (router.create_dns_record, ("nas.example", "192.0.2.0/24"), "address"),
            (router.create_dns_record, ("nas.example", "2001:db8::1"), "address"),
            (router.delete_dns_record, ("a.example\nsystem reboot",), "domain"),
            (router.delete_dns_record, ("nas.example", "192.0.2.2;"), "address"),
        ):
            with self.subTest(arguments=arguments):
                with self.assertRaises(KeeneticDNSInputError) as error:
                    await operation(*arguments)
                self.assertEqual(error.exception.field, field)
        request.assert_not_called()

    async def test_failed_write_does_not_save_running_configuration(self):
        for body in (
            '{"parse":{"status":[{"status":"error"}]}}',
            '{"ndmErrors":{"status.0":{"code":"7405602"}}}',
            '{}',
        ):
            with self.subTest(body=body):
                request = Mock(return_value=Response(200, "application/json", body))
                router = Router(SimpleNamespace(request=request), token="test-token")
                with self.assertRaises(KeeneticResponseError):
                    await router.delete_dns_record("nas.example")
                request.assert_called_once()

    async def test_save_failure_is_distinct_from_rejected_dns_change(self):
        request = Mock(side_effect=[
            Response(200, "application/json", '{"status":[{"status":"message"}]}'),
            Response(200, "application/json", '{"status":[{"status":"error"}]}'),
        ])
        router = Router(SimpleNamespace(request=request), token="test-token")
        with self.assertRaises(KeeneticDNSPersistError):
            await router.create_dns_record("nas.example", "192.0.2.2")
        self.assertEqual(request.call_count, 2)


class DNSActionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        path = Path(__file__).resolve().parents[1] / "custom_components/ha_keenetic/dns_services.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        setup = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                     and node.name == "async_setup_dns_service")
        namespace = {
            "asyncio": asyncio, "ClientError": ClientError,
            "callback": lambda fn: fn, "HomeAssistant": object, "ServiceCall": object,
            "ServiceResponse": dict, "SupportsResponse": SimpleNamespace(ONLY="only"),
            "ServiceValidationError": ServiceError, "HomeAssistantError": ServiceError,
            "Router": Router, "KeeneticDNSInputError": KeeneticDNSInputError,
            "KeeneticDNSPersistError": KeeneticDNSPersistError,
            "DOMAIN": "ha_keenetic", "CROUTER": "router",
            "vol": SimpleNamespace(Schema=dict, Required=str, Optional=str),
            "cv": SimpleNamespace(string=str),
        }
        exec(compile(ast.Module(body=[setup], type_ignores=[]), str(path), "exec"), namespace)
        self.read = AsyncMock(return_value=[])
        self.create = AsyncMock()
        self.delete = AsyncMock()
        self.hass = SimpleNamespace(
            services=SimpleNamespace(async_register=Mock()),
            data={"ha_keenetic": {"selected": {"router": SimpleNamespace(
                list_dns_records=self.read,
                create_dns_record=self.create,
                delete_dns_record=self.delete,
            )}}},
        )
        namespace["async_setup_dns_service"](self.hass)
        self.actions = {}
        for call in self.hass.services.async_register.call_args_list:
            domain, service, handler = call.args
            self.assertEqual(domain, "ha_keenetic")
            self.actions[service] = handler
            self.assertEqual(call.kwargs.get("supports_response"),
                             "only" if service == "list_dns_records" else None)
        self.action = self.actions["list_dns_records"]

    async def test_returns_records_for_the_selected_entry(self):
        call = SimpleNamespace(data={"entry_id": "selected"})
        self.assertEqual(await self.action(call), {"records": []})
        self.read.assert_awaited_once()

    async def test_unavailable_entry_never_reads_another_router(self):
        call = SimpleNamespace(data={"entry_id": "missing"})
        with self.assertRaisesRegex(ServiceError, "dns_router_unavailable"):
            await self.action(call)
        self.read.assert_not_awaited()

    async def test_refused_token_surfaces_an_action_error(self):
        self.read.side_effect = KeeneticTokenRejected(403, "/rci/ip/host")
        call = SimpleNamespace(data={"entry_id": "selected"})
        with self.assertRaisesRegex(ServiceError, "dns_read_failed") as error:
            await self.action(call)
        self.assertIsInstance(error.exception.__cause__, KeeneticTokenRejected)

    async def test_write_actions_target_selected_router(self):
        for service, mock, fields, address in (
            ("create_dns_record", self.create, {"address": "192.0.2.2"}, "192.0.2.2"),
            ("delete_dns_record", self.delete, {}, None),
        ):
            with self.subTest(service=service):
                call = SimpleNamespace(
                    service=service, data={"entry_id": "selected", "domain": "nas.example", **fields}
                )
                self.assertIsNone(await self.actions[service](call))
                mock.assert_awaited_once_with("nas.example", address)
        self.read.assert_not_awaited()

    async def test_action_reports_local_validation_error(self):
        self.delete.side_effect = KeeneticDNSInputError("domain")
        call = SimpleNamespace(
            service="delete_dns_record", data={"entry_id": "selected", "domain": "invalid name"}
        )
        with self.assertRaisesRegex(ServiceError, "dns_invalid_domain"):
            await self.actions["delete_dns_record"](call)
