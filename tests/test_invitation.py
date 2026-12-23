"""The 6741W event trace must distinguish local closure from a peer response."""

import asyncio
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

from custom_components.comelit_intercom.icona.video_call import _Incoming6741Call


def frame(body, flags=0x40):
    """Minimal synthetic frame, with no apartment or device details."""
    header = bytes([flags, 0x18, 1, 0, 0, 0]) + len(body).to_bytes(2, "big")
    return header + body + bytes(-len(body) % 4) + bytes.fromhex("ffffffff") + bytes(20)


class InvitationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.events = []
        self.queue = asyncio.Queue()
        self.client = SimpleNamespace(send_binary=AsyncMock())
        self.call = _Incoming6741Call(
            self.client,
            SimpleNamespace(response_queue=self.queue),
            frame(b"\x00\x01", 0xC0),
            "0",
            "1",
            Mock(),
            self.events.append,
        )

    async def test_unanswered_preview_does_not_send_release(self):
        await self.call.finish()
        self.client.send_binary.assert_not_awaited()
        self.assertEqual(self.events, ["preview_closed"])

    async def test_remote_end_does_not_imply_answer_confirmation(self):
        self.call.answered = True
        self.queue.put_nowait(frame(b"\x00\x0e"))
        await asyncio.wait_for(self.call.read(), 1)
        await self.call.finish()
        self.assertEqual(self.events, ["remote_release", "signal_already_closed"])

    async def test_signal_sequence_and_local_hangup(self):
        self.call.answered = True
        self.queue.put_nowait(frame(b"\x00\x0c"))
        self.queue.put_nowait(frame(b"\x00\x11\x18" + bytes(5) + b"\x01\x00"))
        task = asyncio.create_task(self.call.read())
        try:
            await asyncio.wait_for(self.call.audio_ready.wait(), 1)
            await self.call.finish()
            self.assertEqual(
                self.events, ["answer_confirmed", "audio_negotiated", "release_sent"]
            )
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
