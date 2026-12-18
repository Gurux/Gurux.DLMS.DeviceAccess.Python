# --------------------------------------------------------------------------
# Gurux Ltd
#
# Copyright (c) Gurux Ltd.
#
# This file is part of Gurux Device Framework.
#
# Commit: $Format:%H$
# Date:   $Format:%cI$
#
# This software is available under either of the following licenses:
#
# 1. GNU General Public License, version 2 only (GPL-2.0-only).
#    See the LICENSE file included with this distribution.
#
# 2. A commercial license granted by Gurux Ltd under a separate written
#    agreement. Use under this option requires a valid commercial license
#    and is governed by the terms of that agreement.
#
# If you have not obtained a commercial license from Gurux Ltd,
# use of this software is governed by GPL-2.0-only.
#
# Commercial licensing: https://www.gurux.fi/
#
# SPDX-License-Identifier: GPL-2.0-only OR LicenseRef-Gurux-Commercial
# --------------------------------------------------------------------------

"""Bounded, fragment-aware DLMS request/reply exchange over IGXAsyncMedia."""

import asyncio
import time
from typing import Any

from gurux_common import ReceiveParameters
from gurux_dlms import GXByteBuffer, GXDLMSException, GXDLMSTranslator, GXReplyData
from gurux_dlms.enums import Command, ErrorCode, InterfaceType

from ._localization import gettext as _
from .gx_packet_trace import GXPacketTrace


class _Transport:
    """Implement packet and multi-block exchanges; callers own the session gate."""

    def _confirmation_frames(self, notify: GXReplyData):
        """Use the native confirmation encoder when available, or frame it with 1.0.208."""
        if hasattr(self.client, "data_notification_confirm"):
            return self.client.data_notification_confirm(notify)

        from gurux_dlms import GXDLMS, GXDLMSLNParameters, _general_signing

        settings = self.client.settings
        cipher = settings.cipher
        if not self.client.use_logical_name_referencing or notify.error:
            raise ValueError(_("Invalid confirmed data notification."))
        if notify.ciphered_command and not (cipher and cipher.security):
            raise ValueError(_("A protected push requires a protected confirmation."))
        pdu = GXByteBuffer()
        pdu.set_uint8(Command.DATA_NOTIFICATION_CONFIRM)
        pdu.set_uint32(notify.invoke_id & 0x40FFFFFF)
        pdu.set_uint8(0)
        if cipher and (cipher.security or _general_signing.enabled(cipher)):
            # Both notification services use the same general ciphering envelope.
            params = GXDLMSLNParameters(
                settings, notify.invoke_id, Command.DATA_NOTIFICATION, 0, None, None, 0xFF
            )
            pdu = GXByteBuffer(GXDLMS.cipher0(params, pdu.array()))
        if settings.gateway:
            raise ValueError(_("The installed DLMS library cannot confirm this push transport."))
        if settings.interface_type == InterfaceType.WRAPPER:
            return [GXDLMS.get_wrapper_frame(settings, Command.DATA_NOTIFICATION_CONFIRM, pdu)]
        if settings.interface_type == InterfaceType.PDU:
            return [pdu.array()]
        if not GXDLMS.use_hdlc(settings.interface_type):
            raise ValueError(_("The installed DLMS library cannot confirm this push transport."))
        GXDLMS.add_llc_bytes(settings, pdu)
        frames = []
        while pdu.available():
            control = settings.get_next_send(False) if frames else 0
            frames.append(GXDLMS.get_hdlc_frame(settings, control, pdu))
        return frames

    async def exchange_async(self, create_messages: Any) -> GXReplyData:
        """Build requests under the gate and return their complete parsed reply.

        Args:
                create_messages: Synchronous callable accepting the Gurux client.

        Raises:
                TimeoutError: Complete packet deadline expired; request is not retried.
                asyncio.CancelledError: Caller cancelled; transport is closed.

        Returns:
                GXReplyData containing the complete parsed response.
        """
        async with self._operation():
            reply = GXReplyData()
            await self.read_data_block_async(create_messages(self.client), reply)
            return reply

    async def read_dlms_packet_async(self, data: Any, reply: GXReplyData) -> None:
        """Exchange one frame without requiring an authenticated association.

        Args:
                data: Protocol frame bytes, a frame sequence where supported, or None to
                send no initial request.
                reply: Mutable Gurux reply accumulator populated in place.

        Raises:
                asyncio.CancelledError: The caller cancels this task while waiting for
                ownership or performing I/O.
                TimeoutError: A bounded meter operation exceeds its deadline.
                OSError: The transport or requested file access fails.
                RuntimeError: Reader lifecycle or event-loop ownership prevents the
                operation.
        """
        async with self._operation(False):
            await self._packet(data, reply)

    async def _packet(self, data, reply) -> None:
        """Send one frame and parse a complete packet within one shared deadline.

        Args:
                data: Protocol frame bytes, a frame sequence where supported, or None to
                send no initial request.
                reply: Mutable Gurux reply accumulator populated in place.
        """
        if data is None and not reply.is_streaming():
            return
        for attempt in range(self._retry_count):
            deadline = time.monotonic() + self._wait_time / 1000
            async with self.media.begin_synchronous():
                if data:
                    delay = self.options.frame_delay / 1000 - (
                        time.monotonic() - self._last_send
                    )
                    if delay > 0:
                        await asyncio.sleep(delay)
                    self._trace(True, data)
                    await asyncio.wait_for(
                        self.media.send(data, None), self._remaining(deadline)
                    )
                    self._last_send = time.monotonic()
                received = GXByteBuffer()
                wire = bytearray()
                notify = GXReplyData()
                parameters = ReceiveParameters()
                hdlc = self.client.interface_type in (
                    InterfaceType.HDLC,
                    InterfaceType.HDLC_WITH_MODE_E,
                    InterfaceType.PLC_HDLC,
                )
                parameters.eop = 0x7E if hdlc else None
                parameters.count = max(1, self.client.get_frame_size(received))
                reply.error = 0
                while True:
                    remaining = self._remaining(deadline)
                    parameters.wait_time = max(1, int(remaining * 1000))
                    parameters.reply = None
                    ok = await asyncio.wait_for(
                        self.media.receive(parameters), remaining
                    )
                    if not ok:
                        raise TimeoutError(_("The meter response timed out."))
                    if not parameters.reply:
                        continue
                    received.set(parameters.reply)
                    wire.extend(parameters.reply)
                    if len(wire) > 16 * 1024 * 1024:
                        raise OSError(_("The received packet exceeds 16 MiB."))
                    while True:
                        previous = received.position
                        had_response = reply.data.size or reply.is_more_data()
                        complete = self.client.get_data(received, reply, notify)
                        if notify.complete and not notify.is_more_data():
                            if notify.command == Command.DATA_NOTIFICATION:
                                if not hasattr(self.client, "data_notification_confirm"):
                                    # 1.0.208 leaves these fields on the main reply.
                                    if not notify.invoke_id:
                                        notify.invoke_id = reply.invoke_id
                                        notify.ciphered_command = reply.ciphered_command
                                if notify.invoke_id & 0x40000000:
                                    for frame in self._confirmation_frames(notify):
                                        self._trace(True, frame)
                                        await asyncio.wait_for(
                                            self.media.send(frame, None), self._remaining(deadline)
                                        )
                                        self._last_send = time.monotonic()
                            if self.on_notification_received:
                                self.on_notification_received(notify)
                            if self.on_notification:
                                self.on_notification(
                                    GXDLMSTranslator().data_to_xml(notify.data)
                                )
                            notify.clear()
                            if not complete and not had_response:
                                reply.clear()
                            consumed = received.position > previous
                            received.trim()
                            if not complete and consumed and received.size:
                                continue
                        break
                    if complete:
                        break
                    if not hdlc:
                        parameters.count = max(1, self.client.get_frame_size(received))
                self._trace(False, wire)
            if reply.error == ErrorCode.REJECTED and attempt + 1 < self._retry_count:
                reply.clear()
                await asyncio.sleep(0.1)
                continue
            if reply.error:
                raise GXDLMSException(reply.error)
            return

    @staticmethod
    def _remaining(deadline: float) -> float:
        """Return positive remaining seconds or raise TimeoutError.

        Args:
                deadline: Absolute deadline in monotonic-clock seconds.

        Returns:
                Positive seconds remaining before the absolute deadline.
        """
        result = deadline - time.monotonic()
        if result <= 0:
            raise TimeoutError(_("The meter response timed out."))
        return result

    def _trace(self, sent: bool, data) -> None:
        """Publish byte copies and optionally textual TX/RX diagnostics.

        Args:
                sent: True for a transmitted packet; False for received bytes.
                data: Protocol frame bytes, a frame sequence where supported, or None to
                send no initial request.
        """
        self._observe(self.on_packet_trace, GXPacketTrace(sent, data))
        if self.options.trace_level:
            self._observe(
                self.on_trace, ("TX: " if sent else "RX: ") + bytes(data).hex(" ")
            )

    async def read_data_block_async(self, data: Any, reply: GXReplyData) -> bool:
        """Exchange frame(s) and follow receiver-ready/streaming response blocks.

        None means no initial frame. No rights check or association requirement
        applies to this protocol escape hatch. Errors and cancellation propagate.

        Args:
                data: Protocol frame bytes, a frame sequence where supported, or None to
                send no initial request.
                reply: Mutable Gurux reply accumulator populated in place.

        Returns:
                True after all frames and response blocks complete without a meter
            error.

        Raises:
                asyncio.CancelledError: The caller cancels this task while waiting for
                ownership or performing I/O.
                TimeoutError: A bounded meter operation exceeds its deadline.
                OSError: The transport or requested file access fails.
                RuntimeError: Reader lifecycle or event-loop ownership prevents the
                operation.
        """
        async with self._operation(False):
            frames = (
                [data]
                if data is None or isinstance(data, (bytes, bytearray, GXByteBuffer))
                else data
            )
            for frame in frames:
                await self._packet(frame, reply)
                while reply.is_more_data():
                    request = (
                        None
                        if reply.is_streaming()
                        else self.client.receiver_ready(reply.more_data)
                    )
                    await self._packet(request, reply)
            return reply.error == 0
