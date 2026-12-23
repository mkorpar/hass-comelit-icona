"""Fixed-width ViP registration and return addresses."""

import unittest
from unittest.mock import AsyncMock, Mock

from custom_components.comelit_intercom.icona.ctpp import ctpp_init_sequence
from custom_components.comelit_intercom.icona.protocol import (
    encode_call_response_ack,
    encode_ctpp_init,
)
from custom_components.comelit_intercom.icona.video_call import _Incoming6741Call
from custom_components.comelit_intercom.icona.vip_listener import VipEventListener


class RegistrationTests(unittest.IsolatedAsyncioTestCase):
    def test_address_fields_for_one_and_two_digits(self):
        for slot in (1, 3, 9, 10, 16, 19):
            with self.subTest(slot=slot):
                base = "SB000001"
                our = base + str(slot)
                caller = our.encode().ljust(10, b"\0")
                callee = base.encode() + b"\0\0"
                trailer = b"\xff" * 4 + caller + callee
                packet = encode_ctpp_init(base, slot, 123)
                self.assertEqual(len(packet), 52)
                self.assertEqual(packet[12:22], caller)
                self.assertEqual(packet[22:24], b"\x10\x0e")
                self.assertEqual(packet[28:], trailer)
                for prefix in (0x1800, 0x1820):
                    ack = encode_call_response_ack(our, base, 123, prefix)
                    self.assertEqual(len(ack), 32)
                    self.assertEqual(ack[8:], trailer)

    def test_overlong_address_is_not_truncated(self):
        with self.assertRaises(ValueError):
            encode_ctpp_init("SB000001", 100, 123)

    async def test_reply_evidence_distinguishes_timeouts(self):
        client = AsyncMock()
        channel = Mock()
        ack = bytes.fromhex("0018112200000000")
        renewal = bytes.fromhex("6018112200000010")
        for frames, expected in [
            ([None, None], ()),
            ([ack, renewal], ((0x1800, 0), (0x1860, 0x10))),
        ]:
            client.read_response.side_effect = frames
            replies = await ctpp_init_sequence(
                client, channel, "SB000001", 16, "SB00000116", 123
            )
            self.assertEqual(replies, expected)

    async def test_invitation_preserves_two_digit_identity_in_reply(self):
        client = AsyncMock()
        ring = Mock()
        incoming = Mock(return_value=True)
        listener = VipEventListener(client, "SB000001", 16, ring, 123, incoming)
        source = b"SB100001\x00\x00"
        destination = b"SB00000116"
        invite = (
            bytes.fromhex("c0180100000000040001")
            + b"PP"
            + b"\xff" * 4
            + source
            + destination
        )
        await listener._process_message(invite)
        incoming.assert_called_once_with("SB100001", 1, invite)
        ring.assert_called_once_with(
            {"caller": "SB100001", "source": "local", "event_type": "ring"}
        )
        client.send_binary.assert_not_awaited()
        session = _Incoming6741Call(
            client, Mock(), invite, destination.decode(), "SB100001", Mock()
        )
        await session.send(flags=0)
        reply = client.send_binary.await_args.args[1]
        self.assertEqual(len(reply), 32)
        self.assertEqual(reply[-20:], destination + source)
