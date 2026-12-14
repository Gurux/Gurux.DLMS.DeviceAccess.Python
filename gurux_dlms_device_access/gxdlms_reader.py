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

"""Public asynchronous DLMS device access facade."""

import asyncio
import copy
from types import TracebackType
from typing import Any

from gurux_compression import MaximumStringLength, V44Decoder, V44Encoder, V44Options
from gurux_dlms.compression import GXCompressionArgs, IGXCompressionNotifier
from gurux_dlms.compression.enums import CompressionOperation

from ._certificates import _Certificates
from ._connection import _Connection
from ._image_update import _ImageUpdate
from ._operations import _Operations
from ._readout import _Readout
from ._session import _Session
from ._sync import install_sync_methods
from ._transport import _Transport
from .gxdlms_connect_options import GXDLMSConnectOptions
from .gxdlms_reader_options import GXDLMSReaderOptions

try:
    from gurux_common.async_media_interface import IGXAsyncMedia
except ImportError:  # Older Gurux Common development builds.
    from gurux_common import IGXAsyncMedia


class _V44Codec(IGXCompressionNotifier):
    """Handle independent V.44 messages requested by the DLMS client."""

    def on_compression(self, args: GXCompressionArgs) -> None:
        """Encode or decode a single message with a fresh dictionary."""
        negotiated = args.options.v44
        options = V44Options(
            default_codeword_size=negotiated.default_codeword_size,
            default_ordinal_size=negotiated.default_ordinal_size,
            max_codewords=negotiated.max_codewords,
            maximum_string_length=MaximumStringLength(negotiated.maximum_string_length),
            history_limit=negotiated.history_limit,
        )
        if args.operation == CompressionOperation.COMPRESS:
            args.output_data = V44Encoder(options).compress(args.input_data)
        else:
            args.output_data = V44Decoder(options).decompress(args.input_data)


class GXDLMSReader(
    _Session,
    _Transport,
    _Connection,
    _Operations,
    _ImageUpdate,
    _Certificates,
    _Readout,
):
    """Serialize one Gurux client and native async media on one event loop.

    Client and media are caller-owned. Public operations are async and expose
    cancellation through asyncio tasks. Callbacks run inline; do not start or
    await another reader operation from a callback. Diagnostic observers may
    be a callable or a sequence; their exceptions are isolated.

    This object is not thread-safe. Use one event loop per reader, or use only
    the blocking facade from one thread. XML/PEM and cryptographic dependency
    calls are synchronous; transport I/O is awaited without a thread lock.

    Attributes:
            client: Caller-owned Gurux client; its mutable protocol state is serialized.
            media: Caller-owned IGXAsyncMedia transport, closed during reader cleanup.
            options: Reader-owned shallow snapshot of constructor settings.
            check_access_rights: Default local permission policy for checked operations.
            on_trace: Optional text diagnostic observer or sequence of observers.
            on_packet_trace: Optional immutable packet-report observer or sequence.
            on_notification: Optional XML notification callback; errors propagate.
            on_notification_received: Optional parsed-notification callback. Consume
                    its mutable reply before returning; errors propagate.
            on_mode_e: Optional host optical callback accepting media, ModeEOperation
                    and baud rate. An awaitable result is awaited under the session
            gate.
            on_key_path_requested: Host-owned key-selection callback. The reader does
                    not subscribe it to client key events or cache selected file paths.
    """

    def __init__(
        self,
        client: Any,
        media: IGXAsyncMedia,
        options: GXDLMSReaderOptions | None = None,
    ) -> None:
        """Snapshot options and bind caller-owned protocol client and transport.

        Args:
                client: Caller-owned Gurux protocol client used to build and parse
                messages.
                media: Caller-owned native IGXAsyncMedia transport; no blocking adapter
                is used.
                options: Settings copied for this reader or operation; None uses the
                documented defaults.
        """
        options = options or GXDLMSReaderOptions()
        options.__post_init__()
        self.client = client
        self.media = media
        self.options = copy.copy(options)
        self.check_access_rights = options.check_access_rights
        self._wait_time = options.wait_time
        self._retry_count = options.retry_count
        self._association_loaded = options.association_view_loaded
        self._connect_options = GXDLMSConnectOptions()
        self._connected = False
        self._opened = False
        self._disposed = False
        self._gate = asyncio.Lock()
        self._owner = None
        self._last_send = 0.0
        self._bound_loop = None
        self._sync_loop = None
        self.on_trace = None
        self.on_packet_trace = None
        self.on_notification = None
        self.on_notification_received = None
        self.on_mode_e = None
        self.on_key_path_requested = None
        self._codec = None
        settings = getattr(client, "settings", None)
        if hasattr(settings, "register_compression_handler"):
            codec = _V44Codec()
            if settings.register_compression_handler(codec):
                self._codec = codec

    @property
    def is_connected(self) -> bool:
        """Whether an authenticated association and an open transport are usable.

        Returns:
                True if the association is usable, media is open, and the reader is not
            disposed.
        """
        return self._connected and self._media_open() and not self._disposed

    async def dispose_async(self) -> None:
        """Permanently close this reader and detach callbacks; repeated calls are safe.

        Raises:
                asyncio.CancelledError: The caller cancels this task while waiting for
                ownership or performing I/O.
                TimeoutError: A bounded meter operation exceeds its deadline.
                OSError: The transport or requested file access fails.
                RuntimeError: Reader lifecycle or event-loop ownership prevents the
                operation.

        Waits for the active operation before cleanup. Media is closed but neither
        the client nor media is disposed. This reader cannot be reconnected afterward.
        """
        async with self._operation(False, True):
            if self._disposed:
                return
            try:
                await self.close_async()
            finally:
                if self._codec is not None:
                    self.client.settings.unregister_compression_handler(self._codec)
                    self._codec = None
                for name in (
                    "on_trace",
                    "on_packet_trace",
                    "on_notification",
                    "on_notification_received",
                    "on_mode_e",
                    "on_key_path_requested",
                ):
                    setattr(self, name, None)
                self.options.initialize_media = None
                self.options.initialize_media_async = None
                self._disposed = True

    async def __aenter__(self) -> "GXDLMSReader":
        """Return this reader; connect explicitly to choose handshake options.

        Returns:
                This reader. Connection establishment remains an explicit operation.
        """
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> bool:
        """Dispose the reader and propagate exceptions from the context body.

        Args:
                exc_type: Exception class from the context body, or None for a normal
                exit.
                exc_value: Exception instance from the context body, or None.
                traceback: Traceback from the context body, or None.

        Returns:
                False so exceptions from the context body are not suppressed.
        """
        await self.dispose_async()
        return False

    def __enter__(self) -> "GXDLMSReader":
        """Return this reader for explicitly connected blocking usage.

        Returns:
                This reader for blocking calls from one thread.
        """
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> bool:
        """Dispose the blocking facade and propagate the context exception.

        Args:
                exc_type: Exception class from the context body, or None for a normal
                exit.
                exc_value: Exception instance from the context body, or None.
                traceback: Traceback from the context body, or None.

        Returns:
                False so exceptions from the context body are not suppressed.
        """
        self.dispose()
        return False


install_sync_methods(GXDLMSReader)
