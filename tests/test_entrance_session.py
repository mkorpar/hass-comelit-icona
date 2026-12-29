"""Simulate the 6741W with queues only, no network or physical relays."""

import asyncio
import sys
import unittest
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

component = Path(__file__).resolve().parents[1] / "custom_components/comelit_intercom"
package = ModuleType("test_component")
package.__path__ = [str(component)]
with patch.dict(sys.modules, {"test_component": package, "homeassistant.core": SimpleNamespace(HomeAssistant=object)}):
    from test_component import video_stream
    from test_component.icona import video_call as vc

ENTRANCE = "SB100001"
VIP = {"apt-address": "SB000001", "apt-subaddress": 3}
DOOR = {"apt-address": ENTRANCE, "output-index": 1}


class TestEntrance(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.ctpp = SimpleNamespace(response_queue=asyncio.Queue())
        self.device = SimpleNamespace(open_event=asyncio.Event(), server_channel_id=43)
        self.client = Mock(connected=True)
        self.client.get_channel.return_value = self.ctpp
        self.client.register_placeholder_channel.return_value = self.device
        self.client.open_channel = AsyncMock(side_effect=[
            SimpleNamespace(server_channel_id=n, response_queue=asyncio.Queue(), open_response_body=b"")
            for n in (40, 41, 42)
        ])
        self.sent = []

        async def send(ch, data):
            self.assertIs(ch, self.ctpp)
            self.sent.append(data)
            if data[8:10] == bytes.fromhex("0070"):
                for seq, size in [(4, 10), (5, 14)]:
                    ch.response_queue.put_nowait(bytes([64, 24, 1, 0, seq, 8, 0, size])+bytes(size))

        async def read(ch, timeout):
            return await ch.response_queue.get()

        self.client.send_binary = send
        self.client.read_response = read
        self.device.open_event.set()
        self.ctpp.response_queue.put_nowait(bytes.fromhex("0018010000000000"))
        self.rx = Mock(start_control=AsyncMock(), start_media=AsyncMock(), stop=AsyncMock(),
                       wait_for_first_video=AsyncMock(return_value=True), running=True)
        coordinator = SimpleNamespace(ctpp_lock=asyncio.Lock(), events_manager=None, server_info={"model":"MSVF"})
        self.manager = video_stream.ComelitStreamManager(
            SimpleNamespace(loop=asyncio.get_running_loop()), "panel.invalid", 0, "", lambda: VIP,
            lambda: self.client, coordinator,
        )
        self.manager._server = Mock(client_count=0)
        self.manager._arm_idle_monitor = Mock()
        self.addAsyncCleanup(self.manager._stop_session, "test")

    async def test_probe_before_connection_does_not_call_panel(self):
        self.manager._server = None
        self.client.connected = False
        server = Mock(start=AsyncMock(), rtsp_url="rtsp://127.0.0.1:1234/intercom")
        with patch.object(video_stream, "LocalRtspServer", return_value=server):
            self.assertEqual(await self.manager.async_probe_source(), server.rtsp_url)
            self.client.connected = True
            self.assertEqual(await self.manager.async_probe_source(), server.rtsp_url)
        server.start.assert_awaited_once()
        self.assertIsNone(self.manager._session)
        self.client.open_channel.assert_not_awaited()
        self.assertFalse(self.sent)

    async def start(self, preview=True):
        real_sleep = asyncio.sleep

        async def fast(seconds):
            await real_sleep(0 if seconds >= 0.05 else seconds)

        with patch.object(vc, "RtpReceiver", return_value=self.rx), patch.object(asyncio, "sleep", fast):
            self.assertTrue(await self.manager.async_start_inbound(ENTRANCE, 1, preview_only=preview))
        return self.manager._session

    async def test_manual_uses_existing_channels_once(self):
        session = await self.start()
        self.assertTrue(session.awaiting_answer)
        self.rx.start_audio_sender.assert_not_called()
        self.assertFalse(any(f[8:10] == b"\x00\x70" for f in self.sent))
        router = session._tcp_task
        await asyncio.gather(self.manager.async_answer_inbound(), self.manager.async_answer_inbound())
        self.assertIs(router, session._tcp_task)
        self.assertEqual(self.client.open_channel.await_count, 3)
        self.assertEqual(sum(f[8:10] == b"\x00\x70" for f in self.sent), 1)
        self.rx.start_audio_sender.assert_called_once_with(43)
        await self.manager.async_release_after_snapshot(asyncio.get_running_loop().time(), 0)
        self.assertTrue(session.active)

    async def test_missing_still_preserves_live_invitation(self):
        session = await self.start()
        self.rx.get_jpeg_frame = AsyncMock(return_value=None)
        self.assertIsNone(await self.manager.async_get_image(ENTRANCE))
        self.assertTrue(session.awaiting_answer)
        self.assertTrue(await self.manager.async_answer_inbound())

    async def test_changed_channel_rejects_answer(self):
        await self.start()
        self.client.get_channel.return_value = object()
        before = len(self.sent)
        with self.assertRaises(vc.VideoCallError):
            await self.manager.async_answer_inbound()
        self.assertEqual(len(self.sent), before)
        self.assertFalse(self.manager.session_active)

    async def test_auto_answer_still_works(self):
        session = await self.start(False)
        self.assertFalse(session.awaiting_answer)
        self.rx.start_audio_sender.assert_called_once_with(43)

    async def test_preview_expiry_rejects_late_answer(self):
        session = await self.start()
        await self.manager.async_release_after_snapshot(asyncio.get_running_loop().time(), 0)
        self.assertFalse(session.active)
        self.assertFalse(await self.manager.async_answer_inbound())

    async def test_missing_audio_releases_preview(self):
        self.device.open_event.clear()
        await self.start()
        with patch.object(vc, "VIDEO_RESPONSE_TIMEOUT", 0.01), self.assertRaises(vc.VideoCallError):
            await self.manager.async_answer_inbound()
        self.assertFalse(self.manager.session_active)
        self.rx.start_audio_sender.assert_not_called()

    async def test_matching_door_requires_correlated_ack(self):
        await self.start()
        self.assertFalse(await self.manager.async_unlock_active({**DOOR, "apt-address":"SB100002"}))
        with self.assertRaises(vc.VideoCallError):
            await self.manager.async_unlock_active(DOOR)
        await self.manager.async_answer_inbound()
        sent = len(self.sent)
        opening = asyncio.create_task(self.manager.async_unlock_active(DOOR))
        await asyncio.sleep(0)
        frame, = self.sent[sent:]
        self.assertEqual(frame[6:10], bytes.fromhex("000d002d"))
        self.assertEqual(frame[10:20], b"SB100001\x00\x00")
        self.assertEqual(frame[20:24], bytes.fromhex("01000000"))
        self.assertEqual(frame[-20:], b"SB0000013\x00SB000001\x00\x00")
        ack = bytearray(b"\x00\x18" + frame[2:4] + bytes([6, frame[4], 0, 0]))
        ack[2] ^= 128
        self.ctpp.response_queue.put_nowait(bytes(ack))
        await asyncio.sleep(0)
        self.assertFalse(opening.done())
        ack[5] += 1
        self.ctpp.response_queue.put_nowait(bytes(ack))
        self.assertTrue(await asyncio.wait_for(opening, 1))
        self.assertEqual(len(self.sent),sent+1)

    async def test_unconfirmed_door_is_never_retried(self):
        await self.start(False)
        sent = len(self.sent)
        with self.assertRaises(vc.VideoCallError):
            await self.manager.async_unlock_active(DOOR)
        self.assertEqual(len(self.sent), sent+1)
