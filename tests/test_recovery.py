"""Regression tests for configuration polling and ring listener handoff."""

import asyncio
import unittest
from collections import deque
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from custom_components.comelit_intercom import coordinator, events
from custom_components.comelit_intercom.comelit_client import IconaBridgeClient
from custom_components.comelit_intercom.icona.rtp_receiver import RtpReceiver
from custom_components.comelit_intercom.video_stream import ComelitStreamManager


class RecoveryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        cls = coordinator.ComelitDataUpdateCoordinator
        self.coord = cls.__new__(cls)
        self.coord.recent_events = deque(maxlen=120)
        self.coord.host = "panel.invalid"
        self.coord.port = 64100
        self.coord.token = "private-test-value"
        self.coord.server_info = {"model": "MSVF"}
        self.coord.vip_config = {"old": True}
        self.coord.last_update_success = True

    async def test_close_reset_drops_socket_handles(self):
        client = IconaBridgeClient(self.coord.host)
        writer = Mock(wait_closed=AsyncMock(side_effect=ConnectionResetError))
        client.reader, client.writer = Mock(), writer
        client.open_channels["UAUT"] = Mock()
        client._tap_token = 42
        await client.shutdown()
        await client.shutdown()
        writer.close.assert_called_once()
        self.assertIsNone(client.reader)
        self.assertIsNone(client.writer)
        self.assertIsNone(client._tap_token)
        self.assertFalse(client.open_channels)

    async def test_failed_poll_then_fresh_connection(self):
        first, second = AsyncMock(), AsyncMock()
        first.connect.side_effect = ConnectionResetError
        second.authenticate.return_value = 200
        second.get_config.return_value = {"vip": {"apt-subaddress": 3}}
        with patch.object(
            coordinator, "IconaBridgeClient", side_effect=[first, second]
        ):
            with self.assertRaises(coordinator.UpdateFailed):
                await self.coord._async_update_data()
            self.assertEqual(self.coord.vip_config, {"old": True})
            self.coord.last_update_success = False
            data = await self.coord._async_update_data()
        self.assertEqual(data["vip"], {"apt-subaddress": 3})
        self.assertEqual(self.coord.recent_events[-1]["event"], "config_recovered")
        self.assertNotIn(self.coord.token, str(self.coord.recent_events))
        first.shutdown.assert_awaited_once()
        second.shutdown.assert_awaited_once()

    async def test_only_explicit_refusal_requires_reauth(self):
        for code, error in [
            (403, coordinator.ConfigEntryAuthFailed),
            (500, coordinator.UpdateFailed),
        ]:
            client = AsyncMock()
            client.authenticate.return_value = code
            with patch.object(coordinator, "IconaBridgeClient", return_value=client):
                with self.assertRaises(error):
                    await self.coord._async_update_data()
            client.shutdown.assert_awaited_once()

    async def test_silent_panel_times_out(self):
        client = AsyncMock()
        client.authenticate.return_value = 200

        async def stall(_):
            await asyncio.Event().wait()

        client.get_config.side_effect = stall
        timeout = asyncio.timeout
        with (
            patch.object(coordinator, "IconaBridgeClient", return_value=client),
            patch.object(asyncio, "timeout", side_effect=lambda _: timeout(0.01)),
            self.assertRaises(coordinator.UpdateFailed),
        ):
            await self.coord._async_update_data()
        client.shutdown.assert_awaited_once()
        self.assertEqual(self.coord.recent_events[-1]["error"], "TimeoutError")

    async def test_cancelled_poll_closes_without_swallowing_cancellation(self):
        client = AsyncMock()
        client.connect.side_effect = asyncio.CancelledError
        with patch.object(coordinator, "IconaBridgeClient", return_value=client):
            with self.assertRaises(asyncio.CancelledError):
                await self.coord._async_update_data()
        client.shutdown.assert_awaited_once()
        self.assertFalse(self.coord.recent_events)

    async def test_disconnect_during_video_releases_listener_pause(self):
        c = self.coord
        c._shared_client = Mock()
        c._ctpp_init_ts = 0
        mgr = c.events_manager = events.ComelitEventsManager(Mock(), Mock(), c)
        mgr._evaluate = AsyncMock()
        stream = ComelitStreamManager(Mock(), c.host, c.port, c.token, dict, Mock(), c)
        rx = RtpReceiver(c.host)
        session = SimpleNamespace(active=True, rtp_receiver=rx, stop=AsyncMock())
        stream._session = session
        await mgr.async_pause_local()
        listener = Mock(start=AsyncMock())
        with patch.object(events, "VipEventListener", return_value=listener):
            await stream.async_stop_for_reconnect()
            session.stop.assert_awaited_once()
            listener.start.assert_not_awaited()
            c._shared_client = Mock()
            await mgr.async_attach_local()
            listener.start.assert_awaited_once()
        self.assertIs(mgr._local, listener)
        self.assertEqual(c.recent_events[0]["microphone_tx"], 0)
        self.assertEqual(c.recent_events[-1]["event"], "listener_attached")
