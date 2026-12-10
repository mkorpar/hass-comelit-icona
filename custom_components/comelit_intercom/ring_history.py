"""Private, bounded history of ring detections and their camera frames."""

import asyncio
import base64
import logging
import time
from uuid import uuid4

import voluptuous as vol
from homeassistant.auth.permissions.const import POLICY_READ
from homeassistant.core import SupportsResponse
from homeassistant.exceptions import HomeAssistantError, Unauthorized
from homeassistant.helpers import config_validation as cv, entity_registry as er
from homeassistant.helpers.storage import Store
from homeassistant.helpers.dispatcher import async_dispatcher_send

from .const import DOMAIN
from .events import address_matches
from .fcm_push import signal_snapshot

_LOGGER = logging.getLogger(__name__)


class RingHistory:
    def __init__(self, hass, entry, coordinator):
        self.hass = hass
        self.entry = entry
        self.coordinator = coordinator
        self.store = Store(hass, 1, f"{DOMAIN}.{entry.entry_id}.ring_history", private=True)
        self.lock = asyncio.Lock()

    def detected(self, caller):
        entrances = (self.coordinator.vip_config or {}).get("user-parameters", {}).get("entrance-address-book", [])
        addresses = [item["apt-address"] for item in entrances if item.get("apt-address")]
        entrance = next((addr for addr in addresses if address_matches(caller, addr)), None)
        if entrance is None and len(addresses) == 1:
            entrance = addresses[0]
        if entrance:
            row = {"id": uuid4().hex, "at": time.time_ns() // 1_000_000, "entrance": entrance}
            deadline = self.hass.loop.time() + 30
            self.entry.async_create_background_task(
                self.hass, self._capture(row, deadline), "comelit-ring-capture"
            )

    async def _capture(self, row, deadline):
        async with self.lock:
            rows = await self.store.async_load() or []
            await self.store.async_save(([row] + rows)[:20])
        try:
            async with asyncio.timeout_at(deadline):
                image = await self.coordinator.stream.async_ring_image(row["entrance"], deadline)
        except (TimeoutError, RuntimeError) as err:
            _LOGGER.warning("Ring preview unavailable: %s", err)
            return
        if image:
            async_dispatcher_send(self.hass, signal_snapshot(self.entry.entry_id), row["entrance"], image)
            async with self.lock:
                rows = await self.store.async_load() or []
                for item in rows:
                    if item["id"] == row["id"]:
                        item["thumbnail"] = base64.b64encode(image).decode("ascii")
                        await self.store.async_save(rows)
                        break

    async def read(self, entrance):
        async with self.lock:
            return [row for row in await self.store.async_load() or [] if row["entrance"] == entrance]


def register_history(hass):
    if hass.services.has_service(DOMAIN, "ring_history"):
        return

    async def read(call):
        entity_id = call.data["entity_id"]
        if call.context.user_id:
            user = await hass.auth.async_get_user(call.context.user_id)
            if not user or not user.permissions.check_entity(entity_id, POLICY_READ):
                raise Unauthorized()
        entity = er.async_get(hass).async_get(entity_id)
        entry = hass.config_entries.async_get_entry(entity.config_entry_id) if entity and entity.config_entry_id else None
        if not entry or entry.domain != DOMAIN or entity.platform != DOMAIN or not entity_id.startswith("camera."):
            raise HomeAssistantError("Unknown Comelit camera")
        entrance = entity.unique_id.removeprefix(f"{entry.unique_id}_camera_")
        return {"detections": await entry.runtime_data.ring_history.read(entrance)}

    hass.services.async_register(DOMAIN, "ring_history", read,
        schema=vol.Schema({vol.Required("entity_id"): cv.entity_id}), supports_response=SupportsResponse.ONLY)
