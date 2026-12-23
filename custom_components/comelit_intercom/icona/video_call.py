"""Video call signaling via TCP to trigger UDP video streaming."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import struct
import time
from collections.abc import Awaitable, Callable
from functools import partial

from .channels import Channel, ChannelType
from .client import IconaBridgeClient
from .const import is_verbose_logging
from .ctpp import ctpp_init_sequence
from .exceptions import VideoCallError
from .models import DeviceConfig
from .protocol import (
    device_request_ack_timestamp,
    encode_answer_peer,
    encode_call_ack,
    encode_call_accepted,
    encode_call_init,
    encode_call_response_ack,
    encode_door_open_during_video,
    encode_rtpc2_ready,
    encode_rtpc_link,
    encode_video_config,
    encode_video_config_resp,
)
from .rtp_receiver import RtpReceiver
from .rtsp_server import LocalRtspServer
from .vip_listener import (
    ACTION_IN_ALERTING,
    PREFIX_CALL_INIT,
    PREFIX_VIP_EVENT,
    _extract_caller,
    parse_ctpp_message,
)

_LOGGER = logging.getLogger(__name__)

VIDEO_RESPONSE_TIMEOUT = 5.0  # device can be slow to respond to CTPP signaling
VIDEO_SESSION_TIMEOUT = 120.0
VIDEO_READY_TIMEOUT = 6.0  # max wait for first media packet after signaling

# CTPP message counter increment constants (from PCAP analysis)
# Bytes [4-5] in CTPP body encode two independent sub-counters:
#   byte[4] increments by 1 → adds 0x00010000 to the LE32 timestamp field
#   byte[5] increments by 1 → adds 0x01000000 to the LE32 timestamp field
_CTR_INCR_BYTE4 = 0x00010000  # only byte[4] increments
_CTR_INCR_BYTE5 = 0x01000000  # only byte[5] increments
_CTR_INCR_BOTH = 0x01010000  # both byte[4] and byte[5] increment


class VideoCallBusy(VideoCallError):
    """The panel explicitly refused this outbound call with cause 8."""


class VideoMediaTimeout(VideoCallError):
    """The call was set up but no video arrived."""


class _Incoming6741Call:
    """Signaling for the connection the panel opened, through preview, answer and release."""

    def __init__(self, client, channel, invite, source, entrance, ended, observe=None):
        length = int.from_bytes(invite[6:8], "big")
        trailer = 8 + ((length + 3) & ~3)
        if (invite[:2] != b"\xc0\x18" or invite[8:10] != b"\x00\x01"
                or len(invite) != trailer + 24 or invite[trailer:trailer + 4] != b"\xff" * 4):
            raise VideoCallError("Invalid entrance invitation")
        self.client = client
        self.channel = channel
        self.body = invite[8:8 + length]
        self.tag = int.from_bytes(invite[2:4], "little")
        self.seq = invite[5]
        self.ack = (invite[4] + 1) & 255
        self.peer = invite[-20:-10]
        self.source = source.encode("ascii").ljust(10, b"\0")
        self.entrance = entrance.encode("ascii").ljust(10, b"\0")
        self.on_end = ended
        self.observe = observe or (lambda event: None)
        self.closed = False
        self.answered = False
        self.tx_handle = 0
        self.audio_ready = asyncio.Event()
        self.answer_confirmed = asyncio.Event()
        self.pending_ack = None
        self.write_lock = asyncio.Lock()

    async def send(self, body=b"", flags=0x40, confirmation=None):
        async with self.write_lock:
            if self.closed:
                raise VideoCallError("The entrance call has ended")
            seq = self.seq
            if body:
                self.seq = (seq + 1) & 255
            if confirmation is not None:
                self.pending_ack = (self.seq, confirmation)
            header = struct.pack("<BBHBB", flags, 0x18, self.tag ^ 0x80, seq, self.ack)
            frame = header + struct.pack(">H", len(body)) + body + bytes(-len(body) % 4)
            await self.client.send_binary(self.channel, frame + b"\xff" * 4 + self.source + self.peer)

    async def read(self):
        try:
            while not self.closed:
                data = await self.channel.response_queue.get()
                if len(data) < 32 or data[1] != 0x18:
                    continue
                tag = int.from_bytes(data[2:4], "little")
                length = int.from_bytes(data[6:8], "big")
                if len(data) != 32 + ((length + 3) & ~3):
                    continue
                if tag != self.tag:
                    if data[0] == 0x60 and length == 0x10:
                        # Keep the independent registration alive during the call.
                        ts = device_request_ack_timestamp(int.from_bytes(data[2:6], "little"), bool(length))
                        trailer = data[-24:-20] + data[-10:] + data[-20:-10]
                        await self.client.send_binary(self.channel, struct.pack("<HIH", 0x1800, ts, 0) + trailer)
                    continue
                body = data[8:8+length]
                if body:
                    self.ack = (data[4] + 1) & 255
                if body or data[0] == 0x40:
                    await self.send(flags=0)
                if self.pending_ack and data[0] == 0 and not body:
                    seq, confirmed = self.pending_ack
                    if data[5] == seq:
                        confirmed.set()
                if body.startswith(b"\x00\x0e") or data[0] & 0x20:
                    self.observe("remote_release")
                    await self.send(flags=0x20)
                    break
                if self.answered and body[:2] == b"\x00\x0c":
                    if not self.answer_confirmed.is_set():
                        self.observe("answer_confirmed")
                    self.answer_confirmed.set()
                if self.answered and len(body) >= 10 and body[:3] == b"\x00\x11\x18":
                    self.tx_handle = int.from_bytes(body[8:10], "little")
                    if self.tx_handle:
                        if not self.audio_ready.is_set():
                            self.observe("audio_negotiated")
                        self.audio_ready.set()
        except asyncio.CancelledError:
            raise
        except Exception:
            _LOGGER.warning("Incoming intercom signaling stopped", exc_info=True)
        finally:
            self.closed = True
            self.audio_ready.set()
            self.answer_confirmed.set()
            self.on_end()

    async def answer(self, audio_handle, video_body):
        self.answered = True
        await self.send(bytes.fromhex("000c000000000000"))
        self.observe("answer_sent")
        try:
            await asyncio.wait_for(self.answer_confirmed.wait(), timeout=1.0)
        except TimeoutError:
            self.observe("answer_confirmation_timeout")
        offer = bytes.fromhex("0011180200000000") + struct.pack("<Hxx", audio_handle)
        await self.send(offer)
        try:
            await asyncio.wait_for(self.audio_ready.wait(), timeout=VIDEO_RESPONSE_TIMEOUT)
        except TimeoutError as err:
            raise VideoCallError("The panel did not offer a microphone channel after Answer") from err
        if self.closed or not self.tx_handle:
            raise VideoCallError("The entrance ended the call before audio was ready")
        await self.send(b"\x00\x70" + self.entrance + b"\x01\x00")
        await self.send(offer)
        await self.send(video_body)
        return self.tx_handle

    async def unlock(self, relay):
        if not self.answered or self.closed:
            raise VideoCallError("Answer the entrance call before unlocking")
        confirmed = asyncio.Event()
        try:
            await self.send(b"\x00\x2d" + self.entrance + bytes([relay]), confirmation=confirmed)
            await asyncio.wait_for(confirmed.wait(), timeout=3.0)
        except TimeoutError as err:
            raise VideoCallError("No acknowledgement for the entrance unlock") from err
        finally:
            self.pending_ack = None
        return True

    async def finish(self):
        if self.answered and not self.closed:
            await self.send(b"\x00\x0e\x00", flags=0x60)
            self.observe("release_sent")
        elif not self.answered:
            self.observe("preview_closed")
        else:
            self.observe("signal_already_closed")


class VideoCallSession:
    """Manages the TCP signaling and UDP video for a video call.

    Uses the coordinator's shared IconaBridgeClient so video signaling
    and VIP event listening coexist on a single TCP connection. The
    sequence (from PCAP analysis):

    1. Open CTPP channel with apt address (client already authenticated)
    2. Send CTPP init + call initiation
    3. ACK device responses, wait for call acceptance
    4. Open UDPM channel (trailing_byte=1) — extract token from response
    5. Send codec negotiation
    6. Open 2x RTPC channels (trailing_byte=1)
    7. Send RTPC link (using RTPC1 request_id)
    8. Send video config trigger (using RTPC2 request_id)
    9. Start RTP receiver with dynamic IDs from channel setup
    10. Auto-timeout after ~120s
    """

    # Channel names opened by start() — cleaned up on stop without
    # disconnecting the shared client.
    _VIDEO_CHANNEL_NAMES = ("RTPC_DEVICE_REEST", "RTPC_DEVICE", "RTPC2", "RTPC", "UDPM", "CSPB", "CTPP")

    def __init__(
        self,
        client: IconaBridgeClient,
        config: DeviceConfig,
        auto_timeout: bool = True,
        rtsp_server: LocalRtspServer | None = None,
        snapshot_only: bool = False,
        on_call_end: Callable[[], None] | None = None,
        on_timeout: Callable[[], None] | None = None,
        on_ring: Callable[[dict], None] | None = None,
        device_model: str = "",
        on_signal: Callable[[str], None] | None = None,
    ) -> None:
        self._on_signal = on_signal
        self._client = client
        # server-info "model". The 6741W (MSVF) needs a slightly different outbound
        # call (issue #49, docs/PROTOCOL.md §10): no HANGUP/ZERO before peer/accept,
        # and device requests are ACKed in the request's own tag.
        self._is_6741w = device_model == "MSVF"
        self.local_udp_port = 0
        self._config = config
        self._auto_timeout = auto_timeout
        self._snapshot_only = snapshot_only
        self._external_rtsp = rtsp_server is not None
        self._on_call_end = on_call_end
        self._on_timeout = on_timeout
        # Forwarded when a NEW ring is seen on CTPP during this call — the
        # doorbell listener is paused while we hold CTPP, so rings arriving
        # mid-call would otherwise be lost. Deduped per caller.
        self._on_ring = on_ring
        self._last_ring_fired: dict[str, float] = {}
        self._ring_dedup_window = 8.0
        self._rtp_receiver: RtpReceiver | None = None
        self._rtsp_server: LocalRtspServer | None = rtsp_server
        self._timeout_task: asyncio.Task | None = None
        self._tcp_task: asyncio.Task | None = None
        self._tcp_audio_task: asyncio.Task | None = None
        self._ctpp_task: asyncio.Task | None = None
        self._answer_task: asyncio.Task | None = None
        self._active = False
        self._incoming_call: _Incoming6741Call | None = None
        self._incoming_ended = False
        self._release_observer = None
        self._accept_preview: Callable[[], Awaitable[None]] | None = None
        self._outbound_call: tuple[Channel, str, str] | None = None
        self._pending_door_ack: tuple[int, int, bytes, asyncio.Future[None]] | None = None
        # The panel's RTPC channel is the destination for microphone audio.
        self._device_rtpc_req_id: int = 0
        self._talkback_started = False
        # True when this session opened CTPP itself (notifications OFF).
        # False when reusing the coordinator-opened channel (notifications ON).
        # Determines whether _cleanup removes CTPP/CSPB from the client registry.
        self._owns_ctpp: bool = False
        # Shared CTPP counter — updated by _ctpp_monitor_loop and read by
        # async_open_door_on_ctpp.  Protected by _ctpp_lock so door open and
        # keepalive ACKs don't collide on the wire.
        self._call_counter: int = 0
        self._ctpp_lock: asyncio.Lock = asyncio.Lock()

    @property
    def active(self) -> bool:
        """Return True if the video session is currently active."""
        return self._active and not self._incoming_ended

    @property
    def rtp_receiver(self) -> RtpReceiver | None:
        """Return the RTP receiver for getting video frames."""
        return self._rtp_receiver

    @property
    def rtsp_server(self) -> LocalRtspServer | None:
        """Return the RTSP server for go2rtc stream_source."""
        return self._rtsp_server

    def _ts(self) -> int:
        """Return current timestamp for CTPP messages."""
        return int(time.time()) & 0xFFFFFFFF

    # ------------------------------------------------------------------
    # CTPP signaling helpers (shared by start() and _inline_reestablish)
    # ------------------------------------------------------------------

    async def _run_codec_exchange(
        self,
        client: IconaBridgeClient,
        ctpp: Channel,
        our_addr: str,
        entrance_addr: str,
        call_counter: int,
    ) -> int:
        """Drive the codec exchange until call_accepted (0x0002). Returns counter."""
        for i in range(10):
            resp = await client.read_response(ctpp, timeout=VIDEO_RESPONSE_TIMEOUT)
            if not resp or len(resp) < 2:
                break
            msg_type = struct.unpack_from("<H", resp, 0)[0]
            action = struct.unpack_from(">H", resp, 6)[0] if len(resp) >= 8 else 0
            if is_verbose_logging():
                _LOGGER.debug(
                    "Codec exchange %d: type=0x%04X action=0x%04X our_counter=0x%08X",
                    i,
                    msg_type,
                    action,
                    call_counter,
                )
            if msg_type in (0x1860, 0x1800):
                continue
            if msg_type == 0x1840:
                if action == 0x0008:
                    call_counter += _CTR_INCR_BOTH
                    await client.send_binary(
                        ctpp,
                        encode_call_response_ack(our_addr, entrance_addr, call_counter),
                    )
                elif action == 0x0002:
                    call_counter += _CTR_INCR_BYTE5
                    await client.send_binary(
                        ctpp,
                        encode_call_response_ack(our_addr, entrance_addr, call_counter),
                    )
                    if is_verbose_logging():
                        _LOGGER.debug("Codec exchange complete (call accepted)")
                    return call_counter
                else:
                    call_counter += _CTR_INCR_BYTE4
                    await client.send_binary(
                        ctpp,
                        encode_call_response_ack(our_addr, entrance_addr, call_counter),
                    )
        _LOGGER.warning("Codec exchange did not reach call-accepted state")
        return call_counter

    async def _ack_device_rtpc_link(
        self,
        client: IconaBridgeClient,
        ctpp: Channel,
        our_addr: str,
        entrance_addr: str,
        call_counter: int,
    ) -> int:
        """Read and ACK the device's RTPC link (action 0x000A). Returns counter.

        PCAP-verified: during initial start the device sends 0x1840/0x000A;
        during inline re-establishment it sends 0x1860/0x000A instead.
        Both are accepted.
        """
        for _ in range(5):
            resp = await client.read_response(ctpp, timeout=VIDEO_RESPONSE_TIMEOUT)
            if not resp or len(resp) < 2:
                break
            msg_type = struct.unpack_from("<H", resp, 0)[0]
            action = struct.unpack_from(">H", resp, 6)[0] if len(resp) >= 8 else 0
            if msg_type in (0x1840, 0x1860) and action == 0x000A:
                if self._is_6741w:
                    # An ACK reflects the panel's call tag, not our sequence.
                    device_ts = struct.unpack_from("<I", resp, 2)[0]
                    ack_ts = device_request_ack_timestamp(device_ts, has_payload=True)
                    await client.send_binary(
                        ctpp, encode_call_response_ack(our_addr, entrance_addr, ack_ts)
                    )
                    if (ack_ts & 0xFFFF) == (call_counter & 0xFFFF):
                        return (ack_ts & 0xFF000000) | (call_counter & 0xFFFFFF)
                    return call_counter
                call_counter += _CTR_INCR_BYTE5
                await client.send_binary(
                    ctpp,
                    encode_call_response_ack(our_addr, entrance_addr, call_counter),
                )
                return call_counter
            if msg_type == 0x1800:
                continue
        return call_counter

    async def start(self, local_udp_port: int = 0) -> RtpReceiver:
        # A RELEASE may arrive while startup is waiting on a different channel
        # (or on its first video frame). Observe CTPP throughout negotiation.
        refused = asyncio.get_running_loop().create_future()
        def observe(packet: bytes) -> bool:
            if self._outbound_call is None or refused.done():
                return False
            tag = (self._call_counter & 0xFFFF) ^ 0x80
            if (len(packet) != 36 or packet[1] != 0x18
                    or struct.unpack_from("<H", packet, 2)[0] != tag
                    or packet[6:11] != b"\x00\x03\x00\x0e\x08"
                    or packet[12:16] != b"\xff" * 4):
                return False
            refused.set_result((packet, self._outbound_call))
            self._outbound_call = None  # peer already released this call
            return True

        self._client.video_start_response = observe
        setup = asyncio.create_task(self._start(local_udp_port))
        try:
            await asyncio.wait((setup, refused), return_when=asyncio.FIRST_COMPLETED)
            if refused.done():
                packet, (ctpp, caller, entrance) = refused.result()
                ack = device_request_ack_timestamp(struct.unpack_from("<I", packet, 2)[0], True)
                with contextlib.suppress(Exception):
                    await self._client.send_binary(ctpp, encode_call_response_ack(caller, entrance, ack))
                raise VideoCallBusy("Intercom busy (release cause 8)")
            return await setup
        finally:
            self._client.video_start_response = None
            if not setup.done():
                setup.cancel()
            await asyncio.gather(setup, return_exceptions=True)

    async def _start(self, local_udp_port: int) -> RtpReceiver:
        """Execute the full TCP signaling sequence and start UDP receiver.

        The signaling flow matches the real Android app (from PCAP analysis):
        1. Auth → open CTPP + CSPB → CTPP init → ACK device responses
        2. Call init → open UDPM → START UDP CONTROL
        3. Wait for call ACK → codec ack → codec exchange (with UDP running)
        4. Open 2x RTPC → RTPC link → video config → device RTPC → start media
        """
        client = self._client

        try:
            apt_addr = self._config.apt_address
            apt_sub = self._config.apt_subaddress
            # our_addr = full address of the HA/app unit (apt_address + apt_subaddress)
            # This appears as the FIRST address in all CTPP video messages (PCAP-verified).
            our_addr = f"{apt_addr}{apt_sub}"
            # entrance_addr = the entrance panel address from entrance-address-book.
            # This appears as the SECOND address in call-phase messages (PCAP-verified).
            # For init-phase ACKs, we use apt_addr (without sub) as second address.
            entrance_addr = self._config.caller_address or our_addr
            if not self._config.caller_address:
                _LOGGER.warning(
                    "entrance-address-book is empty — using our_addr as entrance_addr. "
                    "Video call may fail if device requires a distinct entrance address."
                )

            # Step 1: Open CTPP + CSPB channels (PCAP shows both are needed).
            # CRITICAL: Use ChannelType.UAUT (type=7) for ALL channels — the real
            # Android app uses type=7 for everything. Using CTPP=16 may cause the
            # device to handle video calls incorrectly.
            #
            # The coordinator opens and initialises CTPP at setup when notifications
            # are enabled; this session reuses it directly. When notifications are
            # disabled, no CTPP exists yet — open and init it here, and take
            # ownership so _cleanup closes it when the session ends.
            ctpp = client.get_channel("CTPP")
            if ctpp is not None:
                self._owns_ctpp = False
                if is_verbose_logging():
                    _LOGGER.debug(
                        "Reusing coordinator CTPP channel (server_id=%d) — skipping ctpp_init (already registered)",
                        ctpp.server_channel_id,
                    )
                if client.get_channel("CSPB") is None:
                    await client.open_channel("CSPB", ChannelType.UAUT)
                # Use a fresh timestamp; call phase needs a different session ID
                # from the VIP init phase (bytes 2-3 of the CTPP timestamp).
                init_ts = self._ts()
            else:
                self._owns_ctpp = True
                ctpp = await client.open_channel("CTPP", ChannelType.UAUT, extra_data=our_addr)
                await client.open_channel("CSPB", ChannelType.UAUT)
                # Step 2: CTPP init + ACK pair (only needed on a fresh channel)
                init_ts = self._ts()
                await ctpp_init_sequence(
                    client,
                    ctpp,
                    apt_addr,
                    apt_sub,
                    our_addr,
                    init_ts,
                    response_timeout=VIDEO_RESPONSE_TIMEOUT,
                )

            # PCAP shows phone proceeds directly to call init after sending ACKs.

            # Register placeholder for device's RTPC channel early — the device
            # opens its own RTPC DURING codec exchange (~4.8s after connect),
            # before we even open our RTPC1/RTPC2 channels. Must be registered
            # here so _dispatch captures it immediately. With the request_id==0
            # filter in _dispatch, this placeholder will NOT steal RTPC1/RTPC2
            # open responses (those go through the request_id!=0 path).
            device_rtpc = client.register_placeholder_channel("RTPC_DEVICE")

            # Step 3: Send call init — uses a new "session" timestamp
            # (PCAP shows call phase uses different session from init phase)
            # PCAP-verified: call_init uses (our_addr, entrance_addr).
            #
            # CRITICAL: The device uses bytes[2-3] of the CTPP body as a
            # "session ID". Init and call phases MUST have different session IDs
            # (different low 16 bits of the timestamp). Since both init_ts and
            # call_ts are generated from int(time.time()) within the same second,
            # they'll be identical. We add 1 to the low byte to force a different
            # session ID while keeping the same counter starting point (high 16 bits).
            call_ts = (init_ts + 1) & 0xFFFFFFFF
            call_init = encode_call_init(our_addr, entrance_addr, call_ts)
            self._outbound_call = (ctpp, our_addr, entrance_addr)
            self._call_counter = call_ts
            await client.send_binary(ctpp, call_init)

            # Step 4: Open UDPM immediately after call init (PCAP order)
            udpm = await client.open_channel("UDPM", ChannelType.UAUT, trailing_byte=1)
            udpm_token = 0x0000
            if len(udpm.open_response_body) >= 18:
                udpm_token = struct.unpack_from("<H", udpm.open_response_body, 16)[0]
                if is_verbose_logging():
                    _LOGGER.debug("UDPM token: 0x%04X", udpm_token)

            # PCAP-verified: control_req_id = UDPM server_channel_id (device-assigned).
            control_req_id = udpm.server_channel_id
            receiver = RtpReceiver(
                client.host,
                client.port,
                control_req_id=control_req_id,
                media_req_id=0,  # set later after RTPC2 opens
                udpm_token=udpm_token,
            )
            self._rtp_receiver = receiver
            if self._is_6741w:
                # 6741W: media runs over TCP, send talk-back over TCP too (#49)
                receiver.set_tcp_audio_writer(client.write_media)
            if not self._snapshot_only:
                if self._rtsp_server and self._external_rtsp:
                    # Reuse coordinator-owned persistent RTSP server
                    self._rtsp_server.reset()
                    rtsp_server = self._rtsp_server
                else:
                    # Standalone mode — create and own our own server
                    rtsp_server = LocalRtspServer()
                    await rtsp_server.start()
                    self._rtsp_server = rtsp_server
                receiver.attach_rtsp_queues(
                    rtsp_server.nal_queue,
                    rtsp_server.audio_queue,
                    rtp_queue=rtsp_server.rtp_queue,
                )
                receiver.attach_backchannel_queue(rtsp_server.backchannel_queue)

            # Open UDP socket + send 2 discovery packets so the device knows
            # our UDP port before video config. Start keepalive immediately so
            # the device doesn't time out during the codec exchange / RTPC setup
            # (which can take 10+ seconds). The PCAP shows keepalives sent
            # throughout the entire session, not just after video starts.
            if self._is_6741w:
                self.local_udp_port = await receiver.start_control(local_udp_port)
            else:
                await receiver.start_control()
            receiver.start_keepalive()

            # Step 5: Wait for device ACK of call init, then send codec msg
            # CRITICAL: Each side maintains its OWN counter independently.
            # PCAP shows client uses call_ts-based counter that increments
            # by 0x10000 per message sent, while device has a completely
            # different counter. We must NEVER adopt the device's counter.
            call_counter = call_ts

            resp1 = await client.read_response(ctpp, timeout=VIDEO_RESPONSE_TIMEOUT)
            if resp1 and len(resp1) >= 6:
                dev_counter = struct.unpack_from("<I", resp1, 2)[0]
                if is_verbose_logging():
                    _LOGGER.debug(
                        "Call response: %d bytes, dev_counter=0x%08X, our_counter=0x%08X",
                        len(resp1),
                        dev_counter,
                        call_counter,
                    )

            # Send codec msg with our own incremented counter.
            # PCAP-verified: only +0x00010000 between call_init and codec
            # (byte[4] increments by 1, byte[5] stays).
            call_counter += _CTR_INCR_BYTE4
            codec_ack = encode_call_ack(our_addr, entrance_addr, call_counter)
            await client.send_binary(ctpp, codec_ack)

            # Step 6: Handle codec exchange (shared helper).
            call_counter = await self._run_codec_exchange(client, ctpp, our_addr, entrance_addr, call_counter)
            self._call_counter = call_counter

            # Step 7: Open 2 RTPC channels (PCAP shows phone opens both)
            # RTPC1 is used for the link message, RTPC2 for video media
            rtpc1 = await client.open_channel("RTPC", ChannelType.UAUT, trailing_byte=1)
            rtpc2 = await client.open_channel(
                "RTPC2",
                ChannelType.UAUT,
                trailing_byte=1,
                wire_name="RTPC",
            )
            # PCAP-verified: media_req_id = RTPC2 server_channel_id (device-assigned).
            # In PCAP: RTPC2 server_channel_id=0x606E (= UDPM server_channel_id + 2).
            media_req_id = rtpc2.server_channel_id
            # Incoming AUDIO RTP (G.711 PCMA, PT8) arrives on RTPC1's channel
            # (media_req_id-1), multiplexed on the same UDP socket as video.
            # Tell the receiver to accept it too (PCAP-verified).
            receiver.set_audio_req_id(rtpc1.server_channel_id)
            if is_verbose_logging():
                _LOGGER.debug(
                    "RTPC channels: rtpc1(audio)=0x%04X, rtpc2(media)=0x%04X",
                    rtpc1.server_channel_id,
                    media_req_id,
                )

            # Step 8: Send RTPC link (references RTPC1)
            # PCAP shows RTPC link reuses the last counter (no increment).
            # Must use server_channel_id (device-assigned), not local request_id.
            rtpc_link = encode_rtpc_link(our_addr, entrance_addr, rtpc1.server_channel_id, call_counter)
            await client.send_binary(ctpp, rtpc_link)
            if is_verbose_logging():
                _LOGGER.debug("Sent RTPC link, our_counter=0x%08X", call_counter)

            # The 6741W app acknowledges the panel's audio offer before requesting video.
            if not self._is_6741w:
                call_counter += _CTR_INCR_BYTE4
                vid_config = encode_video_config(our_addr, entrance_addr, media_req_id, call_counter)
                await client.send_binary(ctpp, vid_config)
            # Step 9: Now wait for device to open its own RTPC channel, then ACK
            # its CTPP RTPC link message.
            # PCAP sequence after phone's RTPC link + video config:
            #   device CHAN_OPEN (RTPC) → auto-handled by dispatcher
            #   device CTPP 0x1840/0x000A (device's RTPC link)
            #   phone ACK 0x1800 → call_counter +0x01000000 (only byte[5] +1)
            #   device ACK 0x1800

            # Wait for device to open its own RTPC channel
            try:
                await asyncio.wait_for(device_rtpc.open_event.wait(), timeout=VIDEO_RESPONSE_TIMEOUT)
                self._device_rtpc_req_id = device_rtpc.server_channel_id
                if is_verbose_logging():
                    _LOGGER.debug("Device opened RTPC: 0x%04X", device_rtpc.server_channel_id)
            except TimeoutError:
                _LOGGER.warning("Device RTPC channel not received within timeout")
                raise VideoCallError("Device RTPC channel not received")

            # Read and ACK device's CTPP RTPC link (0x1840/0x000A)
            call_counter = await self._ack_device_rtpc_link(client, ctpp, our_addr, entrance_addr, call_counter)

            if self._is_6741w:
                call_counter += _CTR_INCR_BYTE4
                vid_config = encode_video_config(our_addr, entrance_addr, media_req_id, call_counter)
                await client.send_binary(ctpp, vid_config)

            # Step 9b: Send initial HANGUP/ZERO (0x1840/0x0000) to signal "call accepted".
            # PCAP (PCAPdroid_06_Mar_23_28_05): app sends this ~3s after video setup.
            # Device ACKs with 0x1800/0x0000. This tells the device we're ready.
            # The 30s lease timer runs from here; CALL_END arrives ~30s later.
            # Session restart on CALL_END is handled in _ctpp_monitor_loop.
            #
            # 6741W (MSVF): skip it. A capture of the official app 7.5.2 against a
            # 6741W never sends it, and after it the panel rejects the later
            # peer/accept: no audio, and the call ends after 30 s (issue #49).
            if not self._is_6741w:
                call_counter += _CTR_INCR_BYTE4
                hangup_zero = encode_call_response_ack(our_addr, entrance_addr, call_counter, prefix=0x1840)
                await client.send_binary(ctpp, hangup_zero)
                if is_verbose_logging():
                    _LOGGER.debug("Sent initial HANGUP/ZERO (call accepted), counter=0x%08X", call_counter)

            # Step 10: Set media req_id and start decoder immediately.
            receiver.set_media_req_id(media_req_id)
            await receiver.start_media()

            # Step 10b: Start TCP video reader for RTPC2 BEFORE the CTPP
            # monitor so no firmware variant that streams over TCP loses
            # initial frames.  Start the CTPP monitor immediately after so
            # any device 0x1840 keepalives arriving during the readiness
            # wait are ACKed instead of lingering in the channel buffer.
            self._call_counter = call_counter
            self._tcp_task = asyncio.create_task(self._tcp_video_loop(client, rtpc2, receiver))
            # Audio (G.711 PCMA, PT8) is multiplexed onto RTPC1 as its own TCP
            # channel — 172-byte packets (12-byte RTP + 160-byte A-law frame).
            # In UDP-media firmware audio shares the video socket and this loop
            # simply sees no packets; on TCP-media firmware it is the only place
            # the audio RTP is read.  receive_tcp_rtp PT-routes it to the audio
            # queue, so the same loop handles both channels.
            self._tcp_audio_task = asyncio.create_task(self._tcp_video_loop(client, rtpc1, receiver))
            self._ctpp_task = asyncio.create_task(
                self._ctpp_monitor_loop(
                    client,
                    ctpp,
                    our_addr,
                    entrance_addr,
                    call_counter,
                    rtpc1.server_channel_id,
                    media_req_id,
                )
            )
            self._active = True

            if self._is_6741w:
                await self._send_answer_sequence(
                    client, ctpp, our_addr, entrance_addr, apt_addr, call_counter, media_req_id,
                )

            # Step 10d: Readiness gate — wait until the first real NAL has
            # been queued before reporting the session as ready.  Without
            # this, `Video ready in 1.5s` logs before a single video packet
            # has arrived and downstream clients see a silent stream.
            got_media = await receiver.wait_for_first_video(VIDEO_READY_TIMEOUT)
            if not got_media:
                raise VideoMediaTimeout(
                    f"No video received within {VIDEO_READY_TIMEOUT:.1f}s "
                    f"(udp={receiver.udp_media_packet_count} tcp={receiver.tcp_media_packet_count})"
                )
            if is_verbose_logging():
                _LOGGER.info(
                    "Video flowing via %s transport",
                    "TCP" if receiver.tcp_media_packet_count else "UDP",
                )

            if not self._is_6741w:
                self._answer_task = asyncio.create_task(
                    self._run_answer_sequence(
                        client,
                        ctpp,
                        our_addr,
                        entrance_addr,
                        apt_addr,
                        call_counter,
                        media_req_id,
                    )
                )

            if is_verbose_logging():
                _LOGGER.debug(
                    "RTP receiver fully started: control=0x%04X, media=0x%04X, udpm_token=0x%04X",
                    control_req_id,
                    media_req_id,
                    udpm_token,
                )

            # Step 11: Auto-timeout (skipped when stream handles lifecycle)
            if self._auto_timeout:
                self._timeout_task = asyncio.create_task(self._auto_timeout_loop())

            if is_verbose_logging():
                _LOGGER.info(
                    "Video call session started: our_addr=%s entrance=%s",
                    our_addr,
                    entrance_addr,
                )
            return receiver

        except (VideoMediaTimeout, asyncio.CancelledError):
            await self._cleanup()
            raise
        except Exception as e:
            await self._cleanup()
            raise VideoCallError(f"Failed to start video call: {e}") from e

    async def stop(self, reason: str = "user request") -> None:
        """Stop the video session and clean up."""
        if is_verbose_logging():
            _LOGGER.info("Stopping video call session (%s)", reason)
        await self._cleanup()

    async def _cleanup(self) -> None:
        """Clean up all resources.

        Tasks are cancelled with a 2s timeout on each await. Without the
        timeout, awaiting a cancelled task stuck on a dead TCP connection can
        freeze the event loop for 30-40s (observed on Python 3.14/aarch64).
        """
        incoming, self._incoming_call = self._incoming_call, None
        if incoming and self._client.connected:
            try:
                async with asyncio.timeout(1):
                    await incoming.finish()
            except Exception:
                incoming.observe("release_failed")
        elif incoming:
            incoming.observe("release_disconnected")
        self._active = False
        if self._release_observer is not None and self._client.video_start_response is self._release_observer:
            self._client.video_start_response = None
        self._release_observer = None
        self._accept_preview = None
        self._device_rtpc_req_id = 0
        self._talkback_started = False

        for task_attr in (
            "_timeout_task", "_answer_task", "_tcp_task", "_tcp_audio_task", "_ctpp_task"
        ):
            task = getattr(self, task_attr)
            setattr(self, task_attr, None)
            if task and not task.done():
                task.cancel()
                with contextlib.suppress(BaseException):
                    await asyncio.wait([task], timeout=2.0)

        call, self._outbound_call = self._outbound_call, None
        if call is not None and self._is_6741w and self._client.connected:
            ctpp, our_addr, entrance_addr = call
            counter = (self._call_counter + _CTR_INCR_BYTE4) & 0xFFFFFFFF
            # CTP data carrying RELEASE (0x000E) and a normal-clearing cause.
            # Use the current outbound call tag, then close the media channels.
            release = (
                struct.pack("<HI", 0x1840, counter)
                + struct.pack(">HHBB", 3, 0x000E, 0, 0)
                + b"\xff\xff\xff\xff"
                + our_addr.encode("ascii") + b"\x00"
                + entrance_addr.encode("ascii") + b"\x00\x00"
            )
            messages = [release]
            audio = self._client.get_channel("RTPC")
            video = self._client.get_channel("RTPC2")
            if audio and video:
                # The official client closes its media handles, sends RELEASE,
                # withdraws both offers, then finishes the CTP call with FIN.
                for name in ("RTPC", "RTPC2", "UDPM"):
                    with contextlib.suppress(Exception):
                        await self._client.close_channel(name)
                for step in range(1, 4):
                    # Only the local sequence byte advances.
                    seq = ((counter >> 16) + step) & 0xFF
                    ts = (counter & 0xFF00FFFF) | (seq << 16)
                    if step == 1:
                        messages.append(encode_rtpc_link(our_addr, entrance_addr, audio.server_channel_id, ts, refresh=True))
                    elif step == 2:
                        messages.append(encode_video_config_resp(our_addr, entrance_addr, video.server_channel_id, ts, prefix=0x1840))
                    else:
                        messages.append(encode_answer_peer(our_addr, entrance_addr, ts, renewal=True))
            with contextlib.suppress(Exception):
                async with asyncio.timeout(1.0):
                    for message in messages:
                        await self._client.send_binary(ctpp, message)
                        tag = struct.unpack_from("<H", message, 2)[0] ^ 0x80
                        sequence = (message[4] + 1) & 0xFF
                        trailer = message[-24:-20] + message[-10:] + message[-20:-10]
                        while (reply := await self._client.read_response(ctpp, timeout=0.15)) is not None:
                            if self._is_call_ack(reply, tag, sequence, trailer):
                                if message is release:
                                    _LOGGER.debug("Comelit panel acknowledged call release")
                                break
                            if self._on_ring is not None and len(reply) >= 8:
                                prefix = struct.unpack_from("<H", reply)[0]
                                event = struct.unpack_from(">H", reply, 6)[0]
                                if prefix == PREFIX_CALL_INIT or (
                                    prefix == PREFIX_VIP_EVENT and event == ACTION_IN_ALERTING
                                ):
                                    self._forward_ring(reply)

        receiver, self._rtp_receiver = self._rtp_receiver, None
        if receiver:
            with contextlib.suppress(Exception):
                await receiver.stop()

        if self._rtsp_server and not self._external_rtsp:
            with contextlib.suppress(Exception):
                await self._rtsp_server.stop()
            self._rtsp_server = None

        # Close our channels on the panel before another call reuses the client.
        # Keep the coordinator's CTPP/CSPB registration and TCP connection alive
        # for the doorbell listener and other consumers.
        client = self._client
        if client:
            for name in self._VIDEO_CHANNEL_NAMES:
                if name in ("CTPP", "CSPB") and not self._owns_ctpp:
                    continue
                if client.connected and client.get_channel(name) is not None:
                    with contextlib.suppress(Exception):
                        await asyncio.wait_for(client.close_channel(name), timeout=1.0)
                else:
                    client.remove_channel(name)

    @staticmethod
    async def _tcp_video_loop(
        client: IconaBridgeClient,
        rtpc2: Channel,
        receiver: RtpReceiver,
    ) -> None:
        """Read TCP RTP packets from RTPC2 and feed to receiver.

        The device sends RTP directly over TCP on the RTPC2 channel.
        The client strips the ICONA header before queuing, so the queued
        body is raw RTP starting with 0x80 (RTP version 2).
        """
        try:
            while receiver.running:
                data = await client.read_response(rtpc2, timeout=2.0)
                if data and len(data) >= 12:
                    receiver.receive_tcp_rtp(data)
        except asyncio.CancelledError:
            pass
        except Exception:
            _LOGGER.debug("TCP video loop error", exc_info=True)

    async def _ctpp_monitor_loop(
        self,
        client: IconaBridgeClient,
        ctpp: Channel,
        our_addr: str,
        entrance_addr: str,
        call_counter: int,
        rtpc1_server_id: int,
        media_req_id: int,
    ) -> None:
        """Read and ACK incoming CTPP messages during the active video session.

        The device sends periodic 0x1840 messages throughout the call:
        - 0x0000: keepalive — ACK with bare 0x1800
        - 0x0003 / sub=0x0000: CALL_END — device lease timer expired; perform
            inline re-establishment (same TCP connection, no session restart).
        - 0x0003 / sub=0x000E: CALL_END triggered by door-open relay activation.
            PCAP-verified (camera_feed_with_open_door_local.pcap): same renewal
            sequence as the periodic CALL_END — NOT a bare ACK.
        0x1800 device ACKs are silently ignored.
        """
        try:
            while self._active:
                resp = await client.read_response(ctpp, timeout=2.0)
                if not resp or len(resp) < 2:
                    continue
                msg_type = struct.unpack_from("<H", resp, 0)[0]
                action = struct.unpack_from(">H", resp, 6)[0] if len(resp) >= 8 else 0
                if self._incoming_ended:
                    await self._ack_device_request(client, ctpp, our_addr, entrance_addr, resp, action)
                    return
                sub = struct.unpack_from(">H", resp, 8)[0] if len(resp) >= 10 else 0
                # A NEW incoming ring during our active call — a re-press, or a
                # ring from a different entrance — arrives as 0x18C0/0x0028 or
                # 0x1860/0x0001 (IN_ALERTING). The doorbell listener is paused
                # while we hold CTPP, so this is the only place mid-call rings
                # can be observed; forward them so they still reach HA. This
                # runs before the ACK handling below (0x1860 still gets its
                # bare ACK; 0x18C0 is left as-is, and the per-caller dedup caps
                # any device retransmit storm).
                if self._on_ring is not None and (
                    msg_type == PREFIX_CALL_INIT
                    or (msg_type == PREFIX_VIP_EVENT and action == ACTION_IN_ALERTING)
                ):
                    self._forward_ring(resp)
                if msg_type == 0x1840:
                    if action == 0x0003:
                        # CALL_END (sub=0x0000 = timer, sub=0x000E = door-open triggered)
                        if is_verbose_logging():
                            _LOGGER.debug(
                                "CTPP monitor: CALL_END received (sub=0x%04X) — re-establishing",
                                sub,
                            )
                        try:
                            async with self._ctpp_lock:
                                call_counter = await self._inline_reestablish(
                                    client,
                                    ctpp,
                                    our_addr,
                                    entrance_addr,
                                    rtpc1_server_id,
                                    media_req_id,
                                    call_counter,
                                )
                                self._call_counter = call_counter
                            if is_verbose_logging():
                                _LOGGER.debug("CTPP monitor: re-established, lease renewed")
                        except Exception:
                            _LOGGER.warning(
                                "CTPP monitor: inline re-establish failed — falling back to full session restart",
                                exc_info=True,
                            )
                            self._active = False
                            if self._on_call_end:
                                self._on_call_end()
                            return
                    elif self._is_6741w:
                        await self._ack_device_request(client, ctpp, our_addr, entrance_addr, resp, action)
                    else:
                        # Keepalive (0x0000) or any other non-CALL_END 0x1840 — bare ACK.
                        async with self._ctpp_lock:
                            call_counter += _CTR_INCR_BYTE4
                            self._call_counter = call_counter
                            ack = encode_call_response_ack(our_addr, entrance_addr, call_counter)
                            await client.send_binary(ctpp, ack)
                        if is_verbose_logging():
                            _LOGGER.debug(
                                "CTPP monitor: ACKed 0x1840/0x%04X (sub=0x%04X), counter=0x%08X",
                                action,
                                sub,
                                call_counter,
                            )
                elif msg_type == 0x1860 and self._is_6741w:
                    await self._ack_device_request(client, ctpp, our_addr, entrance_addr, resp, action)
                elif msg_type == 0x1860:
                    # Device 0x1860 messages during an active session (e.g.
                    # 0x000A RTPC link that _ack_device_rtpc_link missed, or
                    # other device-initiated messages) — bare ACK.
                    async with self._ctpp_lock:
                        call_counter += _CTR_INCR_BYTE4
                        self._call_counter = call_counter
                        ack = encode_call_response_ack(our_addr, entrance_addr, call_counter)
                        await client.send_binary(ctpp, ack)
                    if is_verbose_logging():
                        _LOGGER.debug(
                            "CTPP monitor: ACKed 0x1860/0x%04X, counter=0x%08X",
                            action,
                            call_counter,
                        )
                elif msg_type == 0x1800:
                    self._match_door_ack(resp)
                elif is_verbose_logging():
                    _LOGGER.debug(
                        "CTPP monitor: unexpected type=0x%04X (%d bytes)",
                        msg_type,
                        len(resp),
                    )
        except asyncio.CancelledError:
            pass
        except Exception:
            _LOGGER.debug("CTPP monitor loop error", exc_info=True)

    async def _ack_device_request(
        self,
        client: IconaBridgeClient,
        ctpp: Channel,
        our_addr: str,
        entrance_addr: str,
        resp: bytes,
        action: int,
    ) -> None:
        """ACK a device request in the request's own tag (6741W, docs §10.5).

        Our call counter is left untouched: this ACK does not consume one of our
        sequence numbers, it only confirms the device's.
        """
        device_ts = struct.unpack_from("<I", resp, 2)[0]
        ack_ts = device_request_ack_timestamp(device_ts, has_payload=action > 0)
        async with self._ctpp_lock:
            await client.send_binary(ctpp, encode_call_response_ack(our_addr, entrance_addr, ack_ts))
        if is_verbose_logging():
            _LOGGER.debug(
                "CTPP monitor: ACKed device request 0x%04X/0x%04X in its tag, ts=0x%08X",
                struct.unpack_from("<H", resp, 0)[0],
                action,
                ack_ts,
            )

    def _forward_ring(self, resp: bytes) -> None:
        """Parse a ring frame seen mid-call and forward it to the events manager.

        Deduped per caller (the device may retransmit an unACKed ring) so a
        held ring produces at most one event per _ring_dedup_window.
        """
        parsed = parse_ctpp_message(resp)
        if not parsed:
            return
        caller = _extract_caller(
            parsed.get("addresses", []), self._config.apt_address
        )
        # 6741W floor call carries the entrance address; the "FF" origin tag is
        # the only discriminator — report our apartment address so it routes to
        # the Floor call entity (issue #45), matching the VIP listener.
        if parsed.get("call_tag") == b"FF" and self._config.apt_address:
            caller = self._config.apt_address
        now = time.monotonic()
        if now - self._last_ring_fired.get(caller, 0.0) < self._ring_dedup_window:
            return
        self._last_ring_fired[caller] = now
        if is_verbose_logging():
            _LOGGER.debug(
                "CTPP monitor: ring from %s during active call — forwarding", caller
            )
        try:
            self._on_ring(
                {"caller": caller, "source": "local", "event_type": "ring"}
            )
        except Exception:
            _LOGGER.exception("Error forwarding mid-call ring")

    async def _inline_reestablish(
        self,
        client: IconaBridgeClient,
        ctpp: Channel,
        our_addr: str,
        entrance_addr: str,
        rtpc1_server_id: int,
        media_req_id: int,
        call_counter: int,
    ) -> int:
        """Perform inline re-establishment after CALL_END, returning updated counter.

        Full media session restart on the same TCP/CTPP connection — verified
        working in commit efc75d91 on the dedicated-connection architecture and
        confirmed to work identically on the shared-connection architecture.

        Sequence (from working reference implementation):
        1. ACK CALL_END (+byte5)
        2. CTPP init + ACK pair (resets device-side session state)
        3. New call_init + codec exchange (reuse existing RTPC channels)
        4. RTPC_LINK + VIDEO_CONFIG
        5. Wait for device RTPC, ACK its link
        6. HANGUP/ZERO (0x1840/0x0000) — signals "call accepted" to device
        7. Renewal peer/accept (0x1860/0x0070) — triggers audio RTPC reopening
        8. Drain stale RTSP queues
        """
        apt_addr = our_addr[:-1]
        apt_sub = int(our_addr[-1])

        # 1. ACK CALL_END
        call_counter += _CTR_INCR_BYTE5
        await client.send_binary(
            ctpp,
            encode_call_response_ack(our_addr, entrance_addr, call_counter),
        )

        # 2. CTPP init + ACK pair
        init_ts = self._ts()
        await ctpp_init_sequence(
            client,
            ctpp,
            apt_addr,
            apt_sub,
            our_addr,
            init_ts,
            response_timeout=VIDEO_RESPONSE_TIMEOUT,
        )

        # 3. Placeholder for device's new RTPC channel
        device_rtpc = client.register_placeholder_channel("RTPC_DEVICE_REEST")

        # 4. Call init + codec ACK + codec exchange (resets call counter to new ts)
        call_ts = (init_ts + 1) & 0xFFFFFFFF
        call_counter = call_ts
        await client.send_binary(ctpp, encode_call_init(our_addr, entrance_addr, call_ts))
        await client.read_response(ctpp, timeout=VIDEO_RESPONSE_TIMEOUT)
        call_counter += _CTR_INCR_BYTE4
        await client.send_binary(ctpp, encode_call_ack(our_addr, entrance_addr, call_counter))
        call_counter = await self._run_codec_exchange(client, ctpp, our_addr, entrance_addr, call_counter)

        # 5. RTPC_LINK + VIDEO_CONFIG (reuse existing RTPC channels)
        await client.send_binary(
            ctpp,
            encode_rtpc_link(our_addr, entrance_addr, rtpc1_server_id, call_counter),
        )
        call_counter += _CTR_INCR_BYTE4
        await client.send_binary(
            ctpp,
            encode_video_config(our_addr, entrance_addr, media_req_id, call_counter),
        )

        # 6. Wait for device RTPC and ACK its link
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(device_rtpc.open_event.wait(), timeout=VIDEO_RESPONSE_TIMEOUT)
            if device_rtpc.server_channel_id:
                self._device_rtpc_req_id = device_rtpc.server_channel_id
                if self._talkback_started and self._rtp_receiver is not None:
                    self._rtp_receiver.start_audio_sender(self._device_rtpc_req_id)
        call_counter = await self._ack_device_rtpc_link(client, ctpp, our_addr, entrance_addr, call_counter)

        # Follow the same 6741W exception as initial call setup.
        if not self._is_6741w:
            call_counter += _CTR_INCR_BYTE4
            await client.send_binary(
                ctpp,
                encode_call_response_ack(our_addr, entrance_addr, call_counter, prefix=0x1840),
            )

        # The 6741W reads the renewal flag (00) as voice off.
        call_counter += _CTR_INCR_BYTE4
        await client.send_binary(
            ctpp,
            encode_answer_peer(our_addr, entrance_addr, call_counter, renewal=not self._is_6741w),
        )
        if is_verbose_logging():
            _LOGGER.debug("Re-establish: sent peer/accept")

        # 9. Drain stale RTSP queues while keeping RTP seq/ts monotonic
        if self._rtsp_server:
            self._rtsp_server.reset(renewal=True)

        if is_verbose_logging():
            _LOGGER.debug("Re-establish: done, counter=0x%08X", call_counter)
        return call_counter

    async def _run_answer_sequence(
        self,
        client: IconaBridgeClient,
        ctpp: Channel,
        our_addr: str,
        entrance_addr: str,
        apt_addr: str,
        call_counter: int,
        media_req_id: int,
    ) -> None:
        """Run answer sequence as a background task (fire-and-forget)."""
        try:
            await self._send_answer_sequence(
                client,
                ctpp,
                our_addr,
                entrance_addr,
                apt_addr,
                call_counter,
                media_req_id,
            )
        except Exception:
            _LOGGER.warning("Answer sequence failed — continuing with video only", exc_info=True)

    async def _send_answer_sequence(
        self,
        client: IconaBridgeClient,
        ctpp: Channel,
        our_addr: str,
        entrance_addr: str,
        apt_addr: str,
        call_counter: int,
        media_req_id: int,
    ) -> None:
        """Send the initial peer/accept (0x70) to signal "call answered".

        PCAP-verified: pressing the phone button in the app sends a single
        0x1840/0x0070 message. Audio does NOT flow yet — audio only starts
        at the next renewal cycle when _inline_reestablish sends 0x1860/0x0070.

        Uses _ctpp_lock and self._call_counter (not the stale call_counter
        parameter) so the counter is in sync with keepalive ACKs that
        _ctpp_monitor_loop may have sent during the 6s readiness wait.
        """
        async with self._ctpp_lock:
            self._call_counter += _CTR_INCR_BYTE4
            await client.send_binary(
                ctpp,
                encode_answer_peer(our_addr, entrance_addr, self._call_counter),
            )
        if is_verbose_logging():
            _LOGGER.info("Answer peer/accept (0x70) sent — audio should start within ~400ms")

    async def start_inbound(
        self, entrance_addr: str, ring_ts: int, renewal_ack_ts: int = 0,
        preview_only: bool = False, invite: bytes | None = None,
    ) -> RtpReceiver:  # noqa: C901
        """Execute the inbound call answer sequence (PCAP2-verified, steps 1-20).

        Called when the device initiates a ring (PREFIX_CALL_INIT). Reuses the
        existing CTPP channel opened by the coordinator VIP listener.
        Prepares the panel audio channel for talkback.

        preview_only: run the media setup through video-config (which requests
        the stream) but STOP before the PEER + call_accepted messages — i.e.
        never signal the entrance that the call was answered. This is the
        "true preview" experiment: if the device streams video after
        video-config but before accept, we can grab a snapshot without the
        panel showing "answered". If it doesn't, media is gated on accept and
        no frame arrives (logged). No two-way audio in this mode.
        """
        client = self._client
        channel_tasks = []
        try:
            apt_addr = self._config.apt_address
            apt_sub = self._config.apt_subaddress
            our_addr = f"{apt_addr}{apt_sub}"
            # All inbound CTPP messages use our_base_addr as callee (PCAP2-verified).
            our_base_addr = apt_addr

            # Derive fresh_ts from ring_ts via device's proprietary transform (PCAP2-verified).
            _rb = bytearray(struct.pack("<I", ring_ts))
            _rb[0] |= 0x80
            _rb[2], _rb[3] = _rb[3], (_rb[2] + 1) & 0xFF
            fresh_ts = struct.unpack("<I", bytes(_rb))[0]

            ctpp = client.get_channel("CTPP")
            if ctpp is None:
                raise VideoCallError("No held CTPP channel for inbound answer")

            if self._is_6741w:
                if not invite:
                    raise VideoCallError("Missing entrance invitation")
                return await self._start_6741_invitation(ctpp, invite, our_addr, entrance_addr, preview_only)

            def observe_release(packet: bytes) -> bool:
                if (len(packet) >= 12 and packet[:2] in (b"\x40\x18", b"\x60\x18")
                        and packet[6:10] == b"\x00\x03\x00\x0e"
                        and int.from_bytes(packet[2:4], "little") == (ring_ts & 0xFFFF)):
                    self._incoming_ended = True
                    if self._on_call_end:
                        self._on_call_end()
                return False  # Leave the frame available for normal acknowledgement.

            self._release_observer = client.video_start_response = observe_release
            device_rtpc = client.register_placeholder_channel("RTPC_DEVICE")

            # Step 1: ACK ring with fresh_ts
            await client.send_binary(ctpp, encode_call_response_ack(our_addr, our_base_addr, fresh_ts))

            # Steps 2-4 burst: RTPC OPEN + UDPM OPEN + codec ACK within 8ms.
            # PCAP shows all three sent before device ACKs any channel; codec ACK
            # must arrive while channels are still in flight or device ignores it.
            codec_ack = encode_call_ack(our_addr, our_base_addr, fresh_ts, codec_param=0x07)
            rtpc1_task = asyncio.create_task(client.open_channel("RTPC", ChannelType.UAUT, trailing_byte=1))
            channel_tasks.append(rtpc1_task)
            await asyncio.sleep(0)
            udpm_task = asyncio.create_task(client.open_channel("UDPM", ChannelType.UAUT, trailing_byte=1))
            channel_tasks.append(udpm_task)
            await asyncio.sleep(0)
            await client.send_binary(ctpp, codec_ack)

            rtpc1 = await rtpc1_task
            udpm = await udpm_task
            udpm_token = 0
            if len(udpm.open_response_body) >= 18:
                udpm_token = struct.unpack_from("<H", udpm.open_response_body, 16)[0]

            # Step 5: RTP receiver (UDP control + keepalive; media_req_id set after RTPC2)
            control_req_id = udpm.server_channel_id
            receiver = RtpReceiver(
                client.host,
                client.port,
                control_req_id=control_req_id,
                media_req_id=0,
                udpm_token=udpm_token,
            )
            if self._is_6741w:
                # 6741W: media runs over TCP, send talk-back over TCP too (#49)
                receiver.set_tcp_audio_writer(client.write_media)
            if self._rtsp_server and self._external_rtsp:
                self._rtsp_server.reset()
                rtsp_server = self._rtsp_server
            else:
                rtsp_server = LocalRtspServer()
                await rtsp_server.start()
                self._rtsp_server = rtsp_server
            receiver.attach_rtsp_queues(
                rtsp_server.nal_queue,
                rtsp_server.audio_queue,
                rtp_queue=rtsp_server.rtp_queue,
            )
            # Real mic → visitor talk-back: the audio sender pulls browser-mic
            # PCMA from the RTSP backchannel queue (go2rtc ANNOUNCE/RECORD) and
            # forwards it to the device, falling back to silence when quiet.
            receiver.attach_backchannel_queue(rtsp_server.backchannel_queue)
            self._rtp_receiver = receiver
            await receiver.start_control()
            receiver.start_keepalive()

            # Step 6: Wait for device response bundle (drain until non-ring response).
            # Device sends 0x18C0/0x0029 retransmits; ACK them with fresh_ts.
            try:
                async with asyncio.timeout(10.0):
                    while True:
                        data = await ctpp.response_queue.get()
                        if len(data) < 2:
                            continue
                        msg_type = struct.unpack_from("<H", data, 0)[0]
                        action = struct.unpack_from(">H", data, 6)[0] if len(data) >= 8 else 0
                        if msg_type == 0x18C0 and action == 0x0029:
                            await client.send_binary(
                                ctpp, encode_call_response_ack(our_addr, our_base_addr, fresh_ts)
                            )
                            continue
                        if msg_type == 0x1860 and action == 0x0010 and renewal_ack_ts:
                            await client.send_binary(
                                ctpp, encode_call_response_ack(our_addr, our_base_addr, renewal_ack_ts)
                            )
                            await client.send_binary(
                                ctpp,
                                encode_call_response_ack(our_addr, our_base_addr, renewal_ack_ts, prefix=0x1820),
                            )
                            continue
                        if msg_type != 0x18C0:
                            break
            except TimeoutError:
                _LOGGER.warning("start_inbound: no device bundle within 10s — proceeding")

            # Drain any remaining bundle messages before sending ACK2
            await asyncio.sleep(0.05)
            while not ctpp.response_queue.empty():
                try:
                    _fd = ctpp.response_queue.get_nowait()
                except asyncio.QueueEmpty:
                    break
                if renewal_ack_ts and len(_fd) >= 8:
                    _ft = struct.unpack_from("<H", _fd, 0)[0]
                    _fa = struct.unpack_from(">H", _fd, 6)[0]
                    if _ft == 0x1860 and _fa == 0x0010:
                        await client.send_binary(
                            ctpp, encode_call_response_ack(our_addr, our_base_addr, renewal_ack_ts)
                        )
                        await client.send_binary(
                            ctpp,
                            encode_call_response_ack(our_addr, our_base_addr, renewal_ack_ts, prefix=0x1820),
                        )

            # Step 7: ACK2 (fresh_ts + B5) + RTPC2 open simultaneously (PCAP2-verified)
            call_counter = (fresh_ts + _CTR_INCR_BYTE5) & 0xFFFFFFFF
            await client.send_binary(ctpp, encode_call_response_ack(our_addr, our_base_addr, call_counter))
            rtpc2_task = asyncio.create_task(
                client.open_channel("RTPC2", ChannelType.UAUT, trailing_byte=1, wire_name="RTPC")
            )
            channel_tasks.append(rtpc2_task)
            await asyncio.sleep(0)

            # Step 8: Codec ACK retransmit using same counter as ACK2 (PCAP2-verified)
            await client.send_binary(
                ctpp, encode_call_ack(our_addr, our_base_addr, call_counter, codec_param=0x07)
            )

            rtpc2 = await rtpc2_task
            receiver.set_audio_req_id(rtpc1.server_channel_id)
            media_req_id = rtpc2.server_channel_id
            receiver.set_media_req_id(media_req_id)
            await receiver.start_media()

            # Step 9: RTPC2-ready (+B4) — purpose unknown; required by device (PCAP2)
            call_counter = (call_counter + _CTR_INCR_BYTE4) & 0xFFFFFFFF
            await client.send_binary(ctpp, encode_rtpc2_ready(our_addr, our_base_addr, call_counter))

            # Step 10: RTPC link (+B4)
            call_counter = (call_counter + _CTR_INCR_BYTE4) & 0xFFFFFFFF
            await client.send_binary(
                ctpp, encode_rtpc_link(our_addr, our_base_addr, rtpc1.server_channel_id, call_counter)
            )

            # Steps 11-12: Video config (320x240 for inbound, PCAP2-verified) + 3s retransmit
            call_counter = (call_counter + _CTR_INCR_BYTE4) & 0xFFFFFFFF
            vid_cfg = encode_video_config(our_addr, our_base_addr, media_req_id, call_counter, width=320, height=240)
            await client.send_binary(ctpp, vid_cfg)
            await asyncio.sleep(3.0)
            call_counter = (call_counter + _CTR_INCR_BYTE4) & 0xFFFFFFFF
            await client.send_binary(
                ctpp,
                encode_video_config(our_addr, our_base_addr, media_req_id, call_counter, width=320, height=240),
            )
            await asyncio.sleep(0.4)

            self._tcp_task = asyncio.create_task(
                self._tcp_inbound_media_router(client, rtpc1, rtpc2, receiver)
            )
            self._active = True
            self._call_counter = call_counter
            self._accept_preview = partial(
                self._accept_inbound_media, ctpp, device_rtpc, rtpc1, media_req_id,
                our_addr, our_base_addr, call_counter, renewal_ack_ts,
            )
            if preview_only:
                return receiver
            await self.accept_preview()

            # Step 19: Wait for first video frame (adapted to our bool-returning API)
            got_video = await receiver.wait_for_first_video(VIDEO_READY_TIMEOUT)
            if got_video:
                if is_verbose_logging():
                    _LOGGER.info(
                        "Inbound video call ready: our_addr=%s entrance=%s", our_addr, entrance_addr
                    )
            else:
                _LOGGER.warning(
                    "start_inbound: no video within %.1fs — signaling succeeded but device not sending RTP",
                    VIDEO_READY_TIMEOUT,
                )

            # Step 20: Auto-timeout
            if self._auto_timeout:
                self._timeout_task = asyncio.create_task(self._auto_timeout_loop())

            return receiver

        except Exception as e:
            await self._cleanup()
            raise VideoCallError(f"Failed to start inbound call: {e}") from e
        finally:
            for task in channel_tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*channel_tasks, return_exceptions=True)

    async def _start_6741_invitation(self, ctpp, invite, our_addr, entrance, preview_only):
        client = self._client
        def ended():
            self._incoming_ended = True
            if self._active and self._on_call_end:
                self._on_call_end()

        call = self._incoming_call = _Incoming6741Call(client, ctpp, invite, our_addr, entrance, ended, self._on_signal)
        await call.send(flags=0)
        await call.send(call.body)
        await call.send(bytes.fromhex("0003490027000000"))
        self._ctpp_task = asyncio.create_task(call.read())
        panel_audio = client.register_placeholder_channel("RTPC_DEVICE")
        udp = await client.open_channel("UDPM", ChannelType.UAUT, trailing_byte=1)
        audio = await client.open_channel("RTPC", ChannelType.UAUT, trailing_byte=1)
        video = await client.open_channel("RTPC2", ChannelType.UAUT, trailing_byte=1, wire_name="RTPC")
        token = int.from_bytes(udp.open_response_body[16:18], "little")
        rx = self._rtp_receiver = RtpReceiver(client.host, client.port, control_req_id=udp.server_channel_id,
                                              media_req_id=video.server_channel_id, udpm_token=token)
        rx.set_tcp_audio_writer(client.write_media, incoming=True)
        rx.set_audio_req_id(audio.server_channel_id)
        if self._rtsp_server is None:
            self._rtsp_server = LocalRtspServer()
            await self._rtsp_server.start()
        server = self._rtsp_server
        rx.attach_rtsp_queues(server.nal_queue, server.audio_queue, rtp_queue=server.rtp_queue)
        rx.attach_backchannel_queue(server.backchannel_queue)
        await rx.start_control()
        rx.start_keepalive()
        await rx.start_media()
        self._tcp_task = asyncio.create_task(self._tcp_inbound_media_router(client, audio, video, rx, panel_audio))
        request = encode_video_config(our_addr, entrance, video.server_channel_id, 0, width=320, height=240)
        video_body = request[8:8 + int.from_bytes(request[6:8], "big")]
        await call.send(video_body)
        self._active = True

        async def answer():
            self._device_rtpc_req_id = await call.answer(audio.server_channel_id, video_body)
            rx.start_audio_sender(self._device_rtpc_req_id)
        self._accept_preview = answer
        if not preview_only:
            await self.accept_preview()
        return rx

    async def accept_preview(self) -> None:
        """Continue the incoming handshake on the already streaming channels."""
        accept, self._accept_preview = self._accept_preview, None
        if accept is not None:
            await accept()

    async def _accept_inbound_media(
        self, ctpp: Channel, device_rtpc: Channel, rtpc1: Channel, media_req_id: int,
        our_addr: str, our_base_addr: str, call_counter: int, renewal_ack_ts: int,
    ) -> None:
        client = self._client
        call_counter = (call_counter + _CTR_INCR_BYTE4) & 0xFFFFFFFF
        await client.send_binary(
            ctpp, encode_answer_peer(our_addr, our_base_addr, call_counter, inbound=True)
        )

        # Step 14: call_accepted sent TO device (reversed from outbound, PCAP2-verified)
        call_counter = (call_counter + _CTR_INCR_BYTE4) & 0xFFFFFFFF
        await client.send_binary(ctpp, encode_call_accepted(our_addr, our_base_addr, call_counter))

        # Step 15: Drain CTPP — ACK 0x1840/0x000A (rtpc_link) + 0x1840/0x000E (peer)
        # using transform(device_ts). Device opens its RTPC only AFTER receiving these ACKs.
        acked_rtpc_link = False
        acked_peer = False
        drain_deadline = asyncio.get_running_loop().time() + 10.0
        while not (acked_rtpc_link and acked_peer):
            remaining = drain_deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                break
            try:
                data = await asyncio.wait_for(ctpp.response_queue.get(), timeout=remaining)
            except TimeoutError:
                break
            if len(data) < 2:
                continue
            msg_type = struct.unpack_from("<H", data, 0)[0]
            action = struct.unpack_from(">H", data, 6)[0] if len(data) >= 8 else 0
            dev_ts = struct.unpack_from("<I", data, 2)[0] if len(data) >= 6 else 0
            if msg_type == 0x1840:
                _rb = bytearray(struct.pack("<I", dev_ts))
                _rb[0] |= 0x80
                _rb[2], _rb[3] = _rb[3], (_rb[2] + 1) & 0xFF
                ack_ts = struct.unpack("<I", bytes(_rb))[0]
                await client.send_binary(ctpp, encode_call_response_ack(our_addr, our_base_addr, ack_ts))
                if action == 0x000A:
                    acked_rtpc_link = True
                elif action == 0x000E:
                    acked_peer = True
            elif msg_type == 0x1860 and action == 0x0010 and renewal_ack_ts:
                await client.send_binary(
                    ctpp, encode_call_response_ack(our_addr, our_base_addr, renewal_ack_ts)
                )
                await client.send_binary(
                    ctpp,
                    encode_call_response_ack(our_addr, our_base_addr, renewal_ack_ts, prefix=0x1820),
                )

        # Step 16: Wait for device to open its RTPC channel
        try:
            if not self._device_rtpc_req_id:
                await asyncio.wait_for(device_rtpc.open_event.wait(), timeout=VIDEO_RESPONSE_TIMEOUT)
                self._device_rtpc_req_id = device_rtpc.server_channel_id
            if is_verbose_logging():
                _LOGGER.debug("Inbound: device RTPC=0x%04X", self._device_rtpc_req_id)
            # Step 17: Start audio sender immediately — device requires this for video to flow
            if self._rtp_receiver:
                self._rtp_receiver.start_audio_sender(self._device_rtpc_req_id)
        except TimeoutError:
            _LOGGER.warning("start_inbound: device RTPC not opened within timeout")

        self._call_counter = call_counter
        self._ctpp_task = asyncio.create_task(
            self._ctpp_monitor_loop(
                client,
                ctpp,
                our_addr,
                our_base_addr,
                call_counter,
                rtpc1.server_channel_id,
                media_req_id,
            )
        )
        self._active = True


    def start_talkback(self) -> bool:
        """Forward microphone audio to the panel on the active call."""
        if not self.active or not self._rtp_receiver or not self._device_rtpc_req_id:
            _LOGGER.warning("Cannot start talkback without an active call and panel audio channel")
            return False
        self._rtp_receiver.start_audio_sender(self._device_rtpc_req_id)
        self._talkback_started = True
        return True

    @staticmethod
    async def _tcp_inbound_media_router(
        client: IconaBridgeClient,
        rtpc1: Channel,
        rtpc2: Channel,
        receiver: RtpReceiver,
        panel_channel: Channel | None = None,
    ) -> None:
        """Route TCP RTP from RTPC1 (audio) and RTPC2 (video) into receiver.

        On inbound calls the device streams both tracks over TCP (not UDP).
        The client strips the ICONA header, so queued data is raw RTP.
        """
        channels = (rtpc1, rtpc2, panel_channel) if panel_channel is not None else (rtpc1, rtpc2)
        try:
            while receiver.running:
                for ch in channels:
                    try:
                        data = ch.response_queue.get_nowait()
                        if len(data) >= 12:
                            receiver.receive_tcp_rtp(data)
                    except asyncio.QueueEmpty:
                        pass
                await asyncio.sleep(0.001)
        except asyncio.CancelledError:
            pass
        except Exception:
            _LOGGER.debug("TCP inbound media router error", exc_info=True)

    @staticmethod
    def _is_call_ack(response: bytes, tag: int, sequence: int, addresses: bytes) -> bool:
        return (
            len(response) == 32
            and response[:2] == b"\x00\x18"
            and response[6:8] == b"\x00\x00"
            and struct.unpack_from("<H", response, 2)[0] == tag
            and response[5] == sequence
            and response[8:] == addresses
        )

    def _match_door_ack(self, response: bytes) -> None:
        pending = self._pending_door_ack
        if pending is None:
            return
        tag, sequence, addresses, future = pending
        if not future.done() and self._is_call_ack(response, tag, sequence, addresses):
            future.set_result(None)

    async def async_open_door_on_ctpp(self, relay_index: int) -> bool:
        """Open the current 6741W entrance and wait for its CTPP acknowledgement."""
        if self._incoming_call is not None:
            return await self._incoming_call.unlock(relay_index)
        if self._outbound_call is None or not self._active:
            return False
        ctpp, our_addr, entrance = self._outbound_call
        future = asyncio.get_running_loop().create_future()
        try:
            async with self._ctpp_lock:
                self._call_counter = (self._call_counter + _CTR_INCR_BYTE4) & 0xFFFFFFFF
                counter = self._call_counter
                # The 6741W 2.1.4 iPhone capture uses the entrance in both
                # destination fields, including the CTPP address trailer.
                payload = encode_door_open_during_video(
                    our_addr, entrance, counter, relay_index, apt_addr=entrance
                )
                self._pending_door_ack = (
                    (counter ^ 0x80) & 0xFFFF,
                    ((counter >> 16) + 1) & 0xFF,
                    payload[24:28] + payload[38:48] + payload[28:38],
                    future,
                )
                await self._client.send_binary(ctpp, payload)
            await asyncio.wait_for(future, timeout=3.0)
        except TimeoutError as err:
            # The relay may already have fired. Let the caller see the failure
            # without issuing another unlock on a different channel.
            raise VideoCallError("The panel did not acknowledge the entrance unlock") from err
        finally:
            self._pending_door_ack = None
        return True

    async def _auto_timeout_loop(self) -> None:
        """Automatically stop the session after VIDEO_SESSION_TIMEOUT."""
        try:
            await asyncio.sleep(VIDEO_SESSION_TIMEOUT)
            if is_verbose_logging():
                _LOGGER.info("Video session timed out after %ds", VIDEO_SESSION_TIMEOUT)
            await self._cleanup()
            if self._on_timeout:
                self._on_timeout()
        except asyncio.CancelledError:
            pass
