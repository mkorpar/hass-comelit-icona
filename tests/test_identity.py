"""Test identity verification with synthetic panel records only."""

import unittest
from unittest.mock import AsyncMock, Mock, patch

from custom_components.comelit_intercom import test_service, user_provisioning


class IdentityTests(unittest.IsolatedAsyncioTestCase):
    def test_separate_user_is_visible_without_returning_user_data(self):
        def app(name, key):
            return {
                "type": 2,
                "name": name,
                "email": "example@example.org",
                "token": key,
            }

        users = {
            "0.0": dict(app("Monitor", "monitor-key"), type=1),
            "0.1": app("Other client", "example-key"),
            "0.2": app("Home Assistant", "separate-key"),
        }
        result = user_provisioning.pairing_summary(users, "EXAMPLE-KEY")
        self.assertEqual(result["configured_slots"][0]["slot"], "0.1")
        self.assertFalse(result["configured_slots"][0]["ha_label"])
        named = result["home_assistant_slots"][0]
        self.assertEqual(named["slot"], "0.2")
        self.assertTrue(named["paired"])
        self.assertFalse(named["matches_config"])
        for secret in ("example-key", "separate-key", "Other client", "example.org"):
            self.assertNotIn(secret, str(result))

    def test_unpaired_registration_never_matches_an_empty_token(self):
        users = {
            "0.1": {"type": 2, "name": "Home%20Assistant", "token": "", "email": ""}
        }
        result = user_provisioning.pairing_summary(users, "")
        self.assertEqual(result["configured_slots"], [])
        self.assertFalse(result["home_assistant_slots"][0]["paired"])

    async def test_only_admins_can_initiate_check_on_idle_intercom(self):
        hass = Mock()
        await test_service.async_setup_test_service(hass)
        handler = next(
            c.args[2]
            for c in hass.services.async_register.call_args_list
            if c.args[1] == "check_identity"
        )
        call = Mock(data={"config_entry_id": "test-entry"})
        hass.auth.async_get_user = AsyncMock(return_value=Mock(is_admin=False))
        entry = Mock(domain="comelit_intercom", data={"web_password": "test"})
        hass.config_entries.async_get_entry.return_value = entry
        with patch.object(
            test_service, "check_pairing", new_callable=AsyncMock
        ) as check:
            self.assertEqual(await handler(call), {"error": "admin_required"})
            hass.auth.async_get_user.return_value.is_admin = True
            entry.runtime_data.stream.session_active = True
            self.assertEqual(await handler(call), {"error": "busy"})
            check.assert_not_awaited()
            entry.runtime_data.stream.session_active = False
            entry.runtime_data.vip_config = {"apt-subaddress": 5}
            check.return_value = {"configured_slots": []}
            self.assertEqual((await handler(call))["vip_subaddress"], 5)
            check.assert_awaited_once()
