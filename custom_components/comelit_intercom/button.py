"""Button platform for talkback on the active Comelit intercom call."""

from __future__ import annotations

from homeassistant.components.button import ButtonEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .coordinator import ComelitDataUpdateCoordinator
from .entity import ComelitEntity


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Comelit button entities."""
    coordinator: ComelitDataUpdateCoordinator = entry.runtime_data
    async_add_entities([ComelitAnswerDoorbellButton(coordinator), ComelitAnswerInvitationButton(coordinator)])


class ComelitAnswerDoorbellButton(ComelitEntity, ButtonEntity):
    """Enable two-way audio on the active intercom call."""

    _attr_name = "Answer doorbell"

    @property
    def available(self) -> bool:
        return self.coordinator.call_available

    def __init__(self, coordinator: ComelitDataUpdateCoordinator) -> None:
        """Initialize the answer doorbell button entity."""
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.entry.unique_id}_answer_doorbell"

    async def async_press(self) -> None:
        """Enable the microphone path on the current video call."""
        if not await self.coordinator.async_answer_inbound():
            raise HomeAssistantError("Could not enable two-way audio for this entrance.")

class ComelitAnswerInvitationButton(ComelitAnswerDoorbellButton):
    """Answer only the current incoming call."""

    _attr_name = "Answer invitation"

    def __init__(self, coordinator):
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.entry.unique_id}_answer_invitation"

    async def async_press(self) -> None:
        if not await self.coordinator.stream.async_answer_inbound():
            raise HomeAssistantError("There is no incoming intercom call to answer.")
