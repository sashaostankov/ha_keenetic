"""Home Assistant actions for the router's static DNS records."""

import asyncio

from aiohttp import ClientError
import voluptuous as vol

from homeassistant.core import HomeAssistant, ServiceCall, ServiceResponse, SupportsResponse, callback
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import config_validation as cv

from .const import CROUTER, DOMAIN
from .keenetic import KeeneticDNSInputError, KeeneticDNSPersistError, Router


@callback
def async_setup_dns_service(hass: HomeAssistant) -> None:
    """Register the DNS actions."""
    def get_router(entry_id: str) -> Router:
        router_data = hass.data.get(DOMAIN, {}).get(entry_id)
        if router_data is None:
            raise ServiceValidationError(
                translation_domain=DOMAIN, translation_key="dns_router_unavailable"
            )
        return router_data[CROUTER]

    async def async_list_dns_records(call: ServiceCall) -> ServiceResponse:
        router = get_router(call.data["entry_id"])
        try:
            records = await router.list_dns_records()
        except (ClientError, asyncio.TimeoutError) as err:
            raise HomeAssistantError(
                translation_domain=DOMAIN, translation_key="dns_read_failed"
            ) from err
        return {"records": records}

    async def async_change_dns_record(call: ServiceCall) -> None:
        router = get_router(call.data["entry_id"])
        domain = call.data["domain"]
        try:
            if call.service == "create_dns_record":
                await router.create_dns_record(domain, call.data["address"])
            else:
                await router.delete_dns_record(domain, call.data.get("address") or None)
        except KeeneticDNSInputError as err:
            raise ServiceValidationError(
                translation_domain=DOMAIN, translation_key=f"dns_invalid_{err.field}"
            ) from err
        except KeeneticDNSPersistError as err:
            raise HomeAssistantError(
                translation_domain=DOMAIN, translation_key="dns_persist_failed"
            ) from err
        except (ClientError, asyncio.TimeoutError) as err:
            raise HomeAssistantError(
                translation_domain=DOMAIN, translation_key="dns_write_failed"
            ) from err

    entry_fields = {vol.Required("entry_id"): cv.string}
    record_fields = {**entry_fields, vol.Required("domain"): cv.string}
    hass.services.async_register(
        DOMAIN,
        "list_dns_records",
        async_list_dns_records,
        schema=vol.Schema(entry_fields),
        supports_response=SupportsResponse.ONLY,
    )
    hass.services.async_register(
        DOMAIN,
        "create_dns_record",
        async_change_dns_record,
        schema=vol.Schema({**record_fields, vol.Required("address"): cv.string}),
    )
    hass.services.async_register(
        DOMAIN,
        "delete_dns_record",
        async_change_dns_record,
        schema=vol.Schema({**record_fields, vol.Optional("address"): cv.string}),
    )
