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

"""Association lifecycle, discovery, invocation counters and optical mode E."""

import asyncio
import copy
import inspect
from pathlib import Path
from typing import Any

from gurux_common import ReceiveParameters
from gurux_dlms import GXReplyData
from gurux_dlms.enums import Authentication, InterfaceType, Security
from gurux_dlms.objects import GXDLMSData, GXDLMSObjectCollection, GXXmlWriterSettings

from ._localization import gettext as _
from .enums import ModeEOperation
from .gxdlms_connect_options import GXDLMSConnectOptions


class _Connection:
    """Manage reusable associations without taking ownership of the client."""

    async def connect_async(self, options: GXDLMSConnectOptions | None = None) -> None:
        """Open/authenticate and optionally discover objects; reuse live sessions.

        Setup settings are copied and retained for reconnects. Packet defaults
        are restored before association discovery. Cancellation closes media.

        Args:
                options: Connection settings copied and retained for reconnects; None
                reuses the previous settings.

        Raises:
                asyncio.CancelledError: The caller cancels this task while waiting for
                ownership or performing I/O.
                TimeoutError: A bounded meter operation exceeds its deadline.
                OSError: The transport or requested file access fails.
                RuntimeError: Reader lifecycle or event-loop ownership prevents the
                operation.
        """
        async with self._operation(False):
            if options is not None:
                options.__post_init__()
                self._connect_options = copy.copy(options)
            if not self.is_connected:
                await self.initialize_connection_async()
            if self._connect_options.read_association_view:
                await self.ensure_association_view_async()

    async def initialize_connection_async(
        self, options: GXDLMSConnectOptions | None = None
    ) -> None:
        """Open and authenticate without discovering the association view.

        Args:
                options: Handshake settings copied and retained for reconnects; None
                reuses the previous settings.

        Raises:
                asyncio.CancelledError: The caller cancels this task while waiting for
                ownership or performing I/O.
                TimeoutError: A bounded meter operation exceeds its deadline.
                OSError: The transport or requested file access fails.
                RuntimeError: Reader lifecycle or event-loop ownership prevents the
                operation.
        """
        async with self._operation(False):
            if options is not None:
                options.__post_init__()
                self._connect_options = copy.copy(options)
            if self.is_connected:
                return
            previous = self._wait_time, self._retry_count
            self._wait_time = self._connect_options.wait_time
            self._retry_count = self._connect_options.retry_count
            try:
                await self._prepare_media()
                await self._update_counter()
                await self._prepare_media()
                await self.snrm_request_async()
                await self.aarq_request_async()
                self._connected = True
            except BaseException:
                self._connected = False
                self._opened = False
                await self.media.close()
                raise
            finally:
                self._wait_time, self._retry_count = previous

    def _media_open(self) -> bool:
        """Read optional transport state; contract-only media use tracked state.

        Returns:
                Whether optional media state or the reader-tracked open state reports an
            open transport.
        """
        value = getattr(self.media, "is_open", None)
        if value is not None:
            return bool(value() if callable(value) else value)
        return self._opened

    async def _prepare_media(self) -> None:
        """Open a closed transport and run one initializer for that opening."""
        if self._media_open():
            return
        if (
            self.client.interface_type == InterfaceType.HDLC_WITH_MODE_E
            and not self.options.initialize_media
            and not self.options.initialize_media_async
        ):
            await self._mode_e(ModeEOperation.INIT_MODE_E, 300)
        await asyncio.wait_for(self.media.open(), self._wait_time / 1000)
        self._opened = True
        if self.options.initialize_media_async:
            await self.options.initialize_media_async(self.media)
        elif self.options.initialize_media:
            self.options.initialize_media(self.media)
        elif self.client.interface_type == InterfaceType.HDLC_WITH_MODE_E:
            await self.initialize_optical_head_async()

    async def snrm_request_async(self) -> None:
        """Negotiate HDLC parameters unless configured to skip pre-established SNRM.

        Raises:
                asyncio.CancelledError: The caller cancels this task while waiting for
                ownership or performing I/O.
                TimeoutError: A bounded meter operation exceeds its deadline.
                OSError: The transport or requested file access fails.
                RuntimeError: Reader lifecycle or event-loop ownership prevents the
                operation.
        """
        async with self._operation(False):
            pre = getattr(self.client, "preEstablishedConnection", False)
            if pre and self._connect_options.ignore_snrm_with_pre_established:
                return
            request = self.client.snrm_request()
            if request:
                reply = GXReplyData()
                await self.read_data_block_async(request, reply)
                self.client.parse_ua_response(reply.data)

    async def aarq_request_async(self) -> None:
        """Negotiate association and perform HLS authentication when required.

        Raises:
                asyncio.CancelledError: The caller cancels this task while waiting for
                ownership or performing I/O.
                TimeoutError: A bounded meter operation exceeds its deadline.
                OSError: The transport or requested file access fails.
                RuntimeError: Reader lifecycle or event-loop ownership prevents the
                operation.
        """
        async with self._operation(False):
            if getattr(self.client, "preEstablishedConnection", False):
                return
            requests = self.client.aarq_request()
            if not requests:
                return
            reply = GXReplyData()
            for request in requests:
                reply.clear()
                await self.read_data_block_async(request, reply)
            self.client.parse_aare_response(reply.data)
            if self.client.authentication > Authentication.LOW:
                for request in self.client.get_application_association_request():
                    reply.clear()
                    await self.read_data_block_async(request, reply)
                self.client.parse_application_association_response(reply.data)

    async def _update_counter(self) -> None:
        """Read a public invocation counter, restoring original security on failure."""
        name = self._connect_options.invocation_counter
        cipher = getattr(self.client, "ciphering", None)
        if not name or cipher is None or cipher.security == Security.NONE:
            return
        fields = (
            "client_address",
            "server_address",
            "authentication",
            "client_to_server_challenge",
            "server_system_title",
        )
        saved = {
            field: getattr(self.client, field)
            for field in fields
            if hasattr(self.client, field)
        }
        security = cipher.security
        signing = getattr(cipher, "signing", None)
        try:
            self.client.client_address = 16
            self.client.authentication = Authentication.NONE
            cipher.security = Security.NONE
            if signing is not None:
                cipher.signing = 0
            if "server_system_title" in saved:
                self.client.server_system_title = None
            await self.snrm_request_async()
            await self.aarq_request_async()
            counter = GXDLMSData(name)
            reply = GXReplyData()
            await self.read_data_block_async(self.client.read(counter, 2), reply)
            value = int(reply.value)
            if not 0 <= value < 0xFFFFFFFF:
                raise OverflowError(_("The invocation counter cannot be incremented."))
            cipher.invocation_counter = value + 1
            await self.disconnect_async()
        finally:
            for field, value in saved.items():
                setattr(self.client, field, value)
            cipher.security = security
            if signing is not None:
                cipher.signing = signing
            await self.media.close()
            self._opened = False

    async def initialize_optical_head_async(self) -> None:
        """Identify an IEC 62056-21 meter and ask the host to switch serial mode.

        on_mode_e(media, ModeEOperation, baud_rate) may be awaitable. The host
        owns serial configuration because IGXAsyncMedia has no serial properties.

        Raises:
                asyncio.CancelledError: The caller cancels this task while waiting for
                ownership or performing I/O.
                TimeoutError: A bounded meter operation exceeds its deadline.
                OSError: The transport or requested file access fails.
                RuntimeError: Reader lifecycle or event-loop ownership prevents the
                operation.
        """
        async with self._operation(False):
            await self._initialize_optical_head()

    async def _initialize_optical_head(self) -> None:
        """Perform bounded identification, optional echo and host mode switching."""
        if self.client.interface_type != InterfaceType.HDLC_WITH_MODE_E:
            return
        if not self.on_mode_e:
            raise RuntimeError(_("An optical mode E callback is required."))
        options = self._connect_options
        await asyncio.sleep(options.optical_head_initial_delay / 1000)
        parameters = ReceiveParameters()
        parameters.eop = b"\n"
        parameters.count = 1
        parameters.wait_time = self._wait_time
        async with self.media.begin_synchronous():
            for attempt in range(2):
                await self.media.send(b"/?!\r\n", None)
                parameters.reply = None
                ok = await self._optical_receive(parameters)
                if ok:
                    break
                await self._mode_e(ModeEOperation.DISCONNECT_MODE_E)
                if attempt:
                    raise TimeoutError(_("Optical identification timed out."))
            data = bytes(parameters.reply or b"")
            if data == b"/?!\r\n":
                parameters.reply = None
                if not await self._optical_receive(parameters):
                    await self._mode_e(ModeEOperation.DISCONNECT_MODE_E)
                    await self._mode_e(ModeEOperation.RECOVER_MODE_E, 9600)
                    await self._mode_e(ModeEOperation.DISCONNECT_MODE_E)
                    raise TimeoutError(_("Optical identification timed out."))
                data = bytes(parameters.reply or b"")
            slash = data.find(b"/")
            data = data[slash:] if slash >= 0 else b""
            if len(data) < 5 or data[0] != 47 or not 48 <= data[4] <= 57:
                parameters.wait_time = options.optical_head_invalid_response_wait_time
                parameters.reply = None
                await self._optical_receive(parameters)
                await self._mode_e(ModeEOperation.DISCONNECT_MODE_E)
                raise ValueError(_("Invalid optical identification response."))
            rates = (300, 600, 1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200)
            await self.media.send(bytes((6, 50, data[4], 50, 13, 10)), None)
            await asyncio.sleep(options.optical_head_switch_delay / 1000)
            parameters.reply = None
            parameters.wait_time = options.optical_head_echo_wait_time
            try:
                await asyncio.wait_for(
                    self.media.receive(parameters), parameters.wait_time / 1000
                )
            except TimeoutError:
                pass
        await self._mode_e(ModeEOperation.SWITCH_MODE_E, rates[data[4] - 48])
        await asyncio.sleep(options.optical_head_ready_delay / 1000)

    async def _optical_receive(self, parameters) -> bool:
        """Convert bounded optical receive timeouts to retryable false results.

        Args:
                parameters: Mutable receive criteria and reply storage; wait_time is
                milliseconds.

        Returns:
                True for a matching optical reply; False for a receive timeout.
        """
        try:
            return await asyncio.wait_for(
                self.media.receive(parameters), parameters.wait_time / 1000
            )
        except TimeoutError:
            return False

    async def _mode_e(self, operation, baud_rate: int = 0) -> None:
        """Await optional host configuration without importing a serial backend.

        Args:
                operation: ModeEOperation requested from the host callback.
                baud_rate: Requested serial baud rate; zero means the operation does not
                select one.
        """
        if not self.on_mode_e:
            raise RuntimeError(_("An optical mode E callback is required."))
        result = self.on_mode_e(self.media, operation, baud_rate)
        if inspect.isawaitable(result):
            await result

    async def ensure_association_view_async(self, force_refresh: bool = False) -> None:
        """Discover once independently of manual object count, or force refresh.

        Args:
                force_refresh: Ignore loaded association state and any cache and request
                a fresh view.

        Raises:
                asyncio.CancelledError: The caller cancels this task while waiting for
                ownership or performing I/O.
                TimeoutError: A bounded meter operation exceeds its deadline.
                OSError: The transport or requested file access fails.
                RuntimeError: Reader lifecycle or event-loop ownership prevents the
                operation.
        """
        async with self._operation():
            if force_refresh or not self._association_loaded:
                reply = await self.exchange_async(lambda c: c.get_objects_request())
                self.client.parse_objects(reply.data, True)
                self._association_loaded = True

    async def get_association_view_async(
        self, output_file: Any = None, force_refresh: bool = False
    ) -> None:
        """Load an XML cache when available, otherwise discover and optionally save.

        Args:
                output_file: Optional XML path. None disables cache/export file access.
                force_refresh: Ignore loaded association state and any cache and request
                a fresh view.

        Raises:
                asyncio.CancelledError: The caller cancels this task while waiting for
                ownership or performing I/O.
                TimeoutError: A bounded meter operation exceeds its deadline.
                OSError: The transport or requested file access fails.
                RuntimeError: Reader lifecycle or event-loop ownership prevents the
                operation.
        """
        async with self._operation():
            path = Path(output_file) if output_file else None
            if (
                path
                and path.is_file()
                and not force_refresh
                and not self._association_loaded
            ):
                objects = GXDLMSObjectCollection.load(str(path))
                self.client.objects.clear()
                self.client.objects.extend(objects)
                self._association_loaded = True
            else:
                await self.ensure_association_view_async(force_refresh)
                if path:
                    settings = GXXmlWriterSettings()
                    settings.values = False
                    self.client.objects.save(str(path), settings)

    async def release_async(self) -> None:
        """Send association release on an open transport; errors propagate.

        Raises:
                asyncio.CancelledError: The caller cancels this task while waiting for
                ownership or performing I/O.
                TimeoutError: A bounded meter operation exceeds its deadline.
                OSError: The transport or requested file access fails.
                RuntimeError: Reader lifecycle or event-loop ownership prevents the
                operation.
        """
        async with self._operation(False):
            if self._media_open() and not getattr(
                self.client, "preEstablishedConnection", False
            ):
                await self.read_data_block_async(
                    self.client.release_request(), GXReplyData()
                )
            self._connected = False

    async def disconnect_async(self) -> None:
        """Send protocol disconnect without closing the caller-owned media.

        Raises:
                asyncio.CancelledError: The caller cancels this task while waiting for
                ownership or performing I/O.
                TimeoutError: A bounded meter operation exceeds its deadline.
                OSError: The transport or requested file access fails.
                RuntimeError: Reader lifecycle or event-loop ownership prevents the
                operation.
        """
        async with self._operation(False):
            try:
                if self._media_open() and not getattr(
                    self.client, "preEstablishedConnection", False
                ):
                    await self.read_data_block_async(
                        self.client.disconnect_request(), GXReplyData()
                    )
            finally:
                self._connected = False

    async def close_async(self) -> None:
        """Release/disconnect and always close media; this reader can reconnect.

        Raises:
                asyncio.CancelledError: The caller cancels this task while waiting for
                ownership or performing I/O.
                TimeoutError: A bounded meter operation exceeds its deadline.
                OSError: The transport or requested file access fails.
                RuntimeError: Reader lifecycle or event-loop ownership prevents the
                operation.
        """
        async with self._operation(False, True):
            try:
                if self._connected and self._media_open():
                    try:
                        await self.release_async()
                    except Exception:
                        pass
                    await self.disconnect_async()
            finally:
                self._connected = False
                self._opened = False
                await self.media.close()
