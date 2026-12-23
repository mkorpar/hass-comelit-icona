"""Live video streaming (and stills) for Comelit entrances.

Holds a SINGLE ViP video call to an entrance panel, feeding a local RTSP server
that Home Assistant's stream component (go2rtc) connects to. Both live view and
still images come from that one call — the intercom serves only one video call
at a time, so anything that opens a second, competing call causes the device to
drop the connection. Keeping a single shared call avoids that churn.

The video session REUSES the coordinator's single shared, authenticated ICONA
connection and its already-open CTPP registration (never a second CTPP — two
CTPP registrations on one ViP identity make the device drop video after ~3s).
Before starting a session the manager pauses the doorbell VIP listener (which
reads from the same CTPP channel), and resumes it once video stops/idles.

Only an incoming entrance invitation can start a video session.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Callable
from typing import TYPE_CHECKING

from homeassistant.core import HomeAssistant

from .icona.client import IconaBridgeClient as SharedIconaClient
from .icona.models import DeviceConfig
from .icona.rtsp_server import LocalRtspServer
from .icona.video_call import VideoCallSession

if TYPE_CHECKING:
    from .coordinator import ComelitDataUpdateCoordinator

_LOGGER = logging.getLogger(__name__)

# Stop the call this long after the last viewer/still request.
_IDLE_TIMEOUT = 30.0
# Grace period after starting a call before health/idle checking (lets media ramp
# and HA/go2rtc connect).
_CONNECT_GRACE = 12.0
# Recycle the call if no new media packets arrive for this long (device dropped
# it — e.g. BrokenPipe — so the next request starts a clean one).
_STALL_TIMEOUT = 10.0
# How long to wait for a freshly-decoded frame for a still.
_SNAPSHOT_TIMEOUT = 8.0


class ComelitStreamManager:
    """Owns one persistent RTSP server and a single incoming ViP video call."""

    def __init__(
        self,
        hass: HomeAssistant,
        host: str,
        port: int,
        token: str,
        vip_provider: Callable[[], dict],
        get_shared_client: Callable[[], SharedIconaClient | None],
        coordinator: ComelitDataUpdateCoordinator,
    ) -> None:
        """Initialize the manager (does not connect until first use)."""
        self.hass = hass
        self._host = host
        self._port = port
        self._token = token
        self._vip = vip_provider
        # Returns the coordinator's single shared authenticated ICONA client
        # (the CTPP owner) — video sessions reuse it and its CTPP channel.
        self._get_shared_client = get_shared_client
        self._coordinator = coordinator
        self._server: LocalRtspServer | None = None
        self._session: VideoCallSession | None = None
        self._call_number = 0
        self._entrance: str | None = None
        self._lock = asyncio.Lock()
        self._idle_task: asyncio.Task | None = None
        self._invited_entrance: str | None = None
        self._preload_task: asyncio.Task | None = None
        self._invitation_deadline = 0.0
        self._invitation_tag: int | None = None
        self._incoming_session: VideoCallSession | None = None
        self._ring_preview: VideoCallSession | None = None
        self._answered_session: VideoCallSession | None = None
        self._last_use = 0.0

    @property
    def session_active(self) -> bool:
        """True while a video/inbound session holds the shared connection."""
        return self._session is not None and self._session.active

    def media_diagnostics(self) -> dict[str, int | bool]:
        """Snapshot the current call without touching the viewer lifetime."""
        receiver = self._session.rtp_receiver if self._session else None
        return {
            "call": self._call_number,
            "active": self.session_active,
            "viewers": self._server.client_count if self._server else 0,
            **(receiver.media_counts() if receiver else {}),
        }

    def _touch(self) -> None:
        self._last_use = self.hass.loop.time()

    async def async_stream_source(self, entrance: str) -> str | None:
        """Expose a listener that only serves invitations for this entrance."""
        async with self._lock:
            await self._ensure_server()
            return self._server.rtsp_url + "/entrance/" + entrance

    async def async_get_image(
        self, entrance: str, width: int | None = None, height: int | None = None
    ) -> bytes | None:
        await self._wait_for_preload(entrance)
        session = self._incoming_session
        if session is None or entrance != self._entrance:
            return None
        return await self.async_ring_image(session)

    def _can_view_incoming(self, path: str) -> bool:
        return (self.session_active and self._session is self._incoming_session
                and path.rstrip("/") in ("/intercom/incoming", f"/intercom/entrance/{self._entrance}"))

    # --- lifecycle -------------------------------------------------------

    async def _ensure_server(self) -> None:
        if self._server is None:
            server = LocalRtspServer(
                incoming_available=self._can_view_incoming,
                on_last_viewer_disconnected=self._on_last_viewer_disconnected,
            )
            await server.start()
            self._server = server
            _LOGGER.debug("RTSP server started at %s", server.rtsp_url)

    async def _on_last_viewer_disconnected(self, server: LocalRtspServer) -> None:
        session = self._session
        async with self._lock:
            if (
                session is not None
                and self._session is session
                and self._server is server
                and session is not self._ring_preview
                and server.viewer_count == 0
            ):
                await self._stop_session("last RTSP viewer disconnected")
                _LOGGER.debug("Comelit call released after the last RTSP viewer disconnected")

    async def _wait_for_preload(self, entrance: str | None = None) -> None:
        task = self._preload_task
        if task and not task.done() and entrance in (None, self._invited_entrance):
            await asyncio.shield(task)

    def preload_ring(self, entrance: str, ring_ts: int, renewal_ack_ts: int, preview_only: bool, invite: bytes) -> bool:
        """Start media on the panel's invitation without dialing the entrance."""
        now = self.hass.loop.time()
        tag = ring_ts & 0xFFFF
        if self._invited_entrance == entrance and now < self._invitation_deadline and self._invitation_tag == tag:
            return True
        if self.session_active or (self._preload_task and not self._preload_task.done()):
            return False
        self._invited_entrance = entrance
        self._invitation_tag = tag
        deadline = self._invitation_deadline = now + 30
        self._preload_task = self._coordinator.entry.async_create_background_task(
            self.hass, self.async_start_inbound(entrance, ring_ts, renewal_ack_ts, preview_only, deadline, invite),
            "comelit-incoming-preview",
        )
        return True

    async def async_start_inbound(
        self, entrance: str, ring_ts: int, renewal_ack_ts: int = 0,
        preview_only: bool = False, deadline: float | None = None, invite: bytes | None = None,
    ) -> bool:
        """Answer a device-initiated ring and start two-way media.

        preview_only: grab the stream WITHOUT sending call_accepted, so the
        entrance never shows the ring as answered (true-preview experiment).
        """
        async with self._lock:
            self._coordinator.record_event("invitation", preview=preview_only)
            client = self._get_shared_client()
            if client is None or not client.connected:
                self._coordinator.record_event("invitation_no_connection")
                _LOGGER.warning("Inbound: shared ICONA connection not available")
                return False

            # If a session is already up, don't stomp it.
            if self._session is not None and self._session.active:
                self._coordinator.record_event("invitation_busy", call=self._call_number)
                _LOGGER.debug("Inbound: a video session is already active — skipping")
                return False

            await self._ensure_server()

            self._call_number += 1
            self._coordinator.record_event("inbound_start", call=self._call_number, preview=preview_only)
            # Pause the doorbell listener so the answer sequence owns CTPP.
            events = self._coordinator.events_manager
            if events is not None:
                with contextlib.suppress(Exception):
                    await events.async_pause_local()

            async with self._coordinator.ctpp_lock:
                vip = self._vip() or {}
                config = DeviceConfig(
                    apt_address=vip.get("apt-address", ""),
                    apt_subaddress=vip.get("apt-subaddress", 0),
                    caller_address=entrance,
                )
                self._server.reset()
                on_ring = events.handle_ring if events is not None else None
                def released() -> None:
                    if self._session is session:
                        self._coordinator.entry.async_create_background_task(
                            self.hass, self._stop_released_invitation(session), "comelit-invitation-ended"
                        )

                call_number = self._call_number

                def observe(event: str) -> None:
                    self._coordinator.record_event(event, call=call_number)

                session = VideoCallSession(
                    client,
                    config,
                    auto_timeout=True,
                    on_call_end=released,
                    on_signal=observe,
                    rtsp_server=self._server,
                    on_ring=on_ring,
                    device_model=self._coordinator.server_info.get("model", ""),
                )
                try:
                    async with asyncio.timeout_at(deadline):
                        await session.start_inbound(
                            entrance, ring_ts, renewal_ack_ts=renewal_ack_ts, preview_only=preview_only, invite=invite,
                        )
                        if not session.active:
                            raise RuntimeError("The entrance invitation ended during setup")
                except (Exception, asyncio.CancelledError) as err:
                    self._coordinator.record_event("inbound_failed", call=self._call_number, error=type(err).__name__)
                    _LOGGER.debug("Incoming video setup ended: %r", err)
                    with contextlib.suppress(Exception):
                        await session.stop()
                    # Hand CTPP back to the doorbell listener.
                    if events is not None:
                        with contextlib.suppress(Exception):
                            await events.async_resume_local()
                    if isinstance(err, asyncio.CancelledError):
                        raise
                    _LOGGER.warning("Incoming video setup failed: %r", err)
                    return False
                self._session = session
                if preview_only:
                    self._ring_preview = session
                    self._coordinator.entry.async_create_background_task(
                        self.hass, self._expire_ring_preview(session, deadline or self.hass.loop.time() + 30),
                        "comelit-inbound-preview-expiry",
                    )
                else:
                    self._answered_session = session

            self._server.mark_ready()
            self._entrance = entrance
            self._incoming_session = session
            self._coordinator.incoming_session_changed(entrance, session)
            self._touch()
            self._arm_idle_monitor()
            self._coordinator.record_event(
                "preview_ready" if preview_only else "answer_ready", **self.media_diagnostics()
            )
            _LOGGER.info(
                "Inbound video %s (entrance %s)",
                "preview started (no accept)" if preview_only else "call answered",
                entrance,
            )
            return True

    async def async_unlock_live_entrance(self, door: dict) -> bool:
        """Use the active call for its matching entrance lock."""
        async with self._lock:
            session = self._session
            if session is None or not session.active or self._entrance != door.get("apt-address"):
                return False
            return await session.async_open_door_on_ctpp(int(door["output-index"]))

    async def async_answer_inbound(self) -> bool:
        """Enable talkback on the existing incoming invitation."""
        await self._wait_for_preload()
        async with self._lock:
            self._coordinator.record_event("answer_requested", call=self._call_number)
            if not self.session_active or self._session is not self._incoming_session:
                self._coordinator.record_event("answer_no_session", call=self._call_number)
                return False
            session = self._session
            if session is not None and session is self._ring_preview:
                try:
                    await session.accept_preview()
                except BaseException as err:
                    self._coordinator.record_event("answer_failed", call=self._call_number, error=type(err).__name__)
                    await self._stop_session("incoming answer failed")
                    raise
            if session is None or not session.start_talkback():
                self._coordinator.record_event("audio_unavailable", call=self._call_number)
                return False
            self._touch()
            self._answered_session = session
            self._ring_preview = None
            self._coordinator.record_event("answer_ready", **self.media_diagnostics())
            return True

    async def async_incoming_stream_source(self) -> str:
        async with self._lock:
            await self._ensure_server()
            return self._server.rtsp_url + "/incoming"

    async def async_ring_image(self, session: VideoCallSession) -> bytes | None:
        if session is not self._incoming_session or not session.active:
            return None
        receiver = session.rtp_receiver
        return await receiver.get_jpeg_frame(timeout=_SNAPSHOT_TIMEOUT) if receiver else None

    async def _stop_released_invitation(self, session: VideoCallSession) -> None:
        async with self._lock:
            if self._incoming_session is session:
                await self._stop_session("entrance ended incoming call")

    async def _expire_ring_preview(self, session: VideoCallSession, deadline: float) -> None:
        await asyncio.sleep(max(0, deadline - self.hass.loop.time()))
        async with self._lock:
            if self._session is session and self._ring_preview is session:
                await self._stop_session("unanswered ring expired")

    async def _stop_session(self, reason: str = "", resume_listener: bool = True) -> None:
        if self._session is not None:
            self._coordinator.record_event("cleanup_started", reason=reason, **self.media_diagnostics())
        if self._incoming_session is not None:
            self._incoming_session = None
            self._server.close_incoming_viewers()
            self._coordinator.incoming_session_changed()
        self._ring_preview = None
        self._answered_session = None
        idle_task, self._idle_task = self._idle_task, None
        if idle_task is not None and idle_task is not asyncio.current_task():
            idle_task.cancel()
        if self._session is not None:
            _LOGGER.debug("Stopping video call (%s)", reason)
            try:
                await self._session.stop()
            except Exception as err:
                self._coordinator.record_event("cleanup_failed", call=self._call_number, error=type(err).__name__)
            else:
                self._coordinator.record_event("local_cleanup_complete", call=self._call_number)
            self._session = None
        self._entrance = None
        if self._server is not None:
            self._server.mark_not_ready()
        # Always clear the video pause. On reconnect the coordinator attaches
        # the listener once the replacement connection has opened CTPP.
        events = self._coordinator.events_manager
        if events is not None:
            with contextlib.suppress(Exception):
                await events.async_resume_local(attach=resume_listener)

    async def async_stop_for_reconnect(self) -> None:
        """Stop any active session without resuming the listener.

        Called by the coordinator when the shared connection dropped — the old
        session holds a reference to the dead client; the coordinator will
        re-attach the listener itself once CTPP is re-opened.
        """
        async with self._lock:
            await self._stop_session("reconnect", resume_listener=False)

    def _arm_idle_monitor(self) -> None:
        if self._idle_task and not self._idle_task.done():
            return
        self._idle_task = self.hass.async_create_background_task(
            self._idle_monitor(), "comelit_stream_idle"
        )

    async def _idle_monitor(self) -> None:
        """Recycle a stalled (dropped) call and stop the call when idle."""
        await asyncio.sleep(_CONNECT_GRACE)
        loop = self.hass.loop
        last_pkts = -1
        stalled_since: float | None = None
        no_viewers_since: float | None = None
        while True:
            await asyncio.sleep(2.0)
            session = self._session
            server = self._server
            if session is None or server is None:
                return
            if not session.active:
                async with self._lock:
                    await self._stop_session("inactive")
                return

            rx = session.rtp_receiver
            pkts = (
                rx.tcp_media_packet_count + rx.udp_media_packet_count if rx else 0
            )
            now = loop.time()

            # Liveness: media must keep flowing while a call is up.
            if pkts != last_pkts:
                last_pkts = pkts
                stalled_since = None
            elif stalled_since is None:
                stalled_since = now
            elif now - stalled_since >= _STALL_TIMEOUT:
                _LOGGER.warning(
                    "Video media stalled %.0fs (device dropped the call?) — recycling",
                    now - stalled_since,
                )
                async with self._lock:
                    await self._stop_session("media stalled")
                return

            # Keep a timeout for snapshots and other calls that never gained
            # an RTSP viewer. Live viewers are handled by the disconnect hook.
            if server.viewer_count or session is self._ring_preview:
                no_viewers_since = None
                continue
            if no_viewers_since is None:
                no_viewers_since = now
            if now - max(no_viewers_since, self._last_use) >= _IDLE_TIMEOUT:
                async with self._lock:
                    if (
                        self._session is session
                        and self._server is server
                        and server.viewer_count == 0
                        and loop.time() - max(no_viewers_since, self._last_use) >= _IDLE_TIMEOUT
                    ):
                        _LOGGER.info("No viewers/stills — stopping live video call")
                        await self._stop_session("idle")
                        return

    async def async_shutdown(self) -> None:
        """Tear down the call and RTSP server (on entry unload)."""
        async with self._lock:
            await self._stop_session("shutdown", resume_listener=False)
            if self._server is not None:
                with contextlib.suppress(Exception):
                    await self._server.stop()
                self._server = None
