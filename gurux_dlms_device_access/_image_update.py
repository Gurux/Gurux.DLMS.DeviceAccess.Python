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

"""Bitmap-aware firmware transfer with bounded verification and recovery."""

import asyncio
from typing import Any

from gurux_dlms import GXByteBuffer, GXDLMSException
from gurux_dlms.enums import DataType, ErrorCode
from gurux_dlms.internal._GXCommon import _GXCommon

from ._localization import gettext as _
from .enums import ImageUpdateStage
from .gx_image_update_options import GXImageUpdateOptions
from .gx_image_update_progress import GXImageUpdateProgress


class _ImageUpdate:
    """Run an entire firmware lifecycle under one serialized operation."""

    @staticmethod
    def _image_matches(target, identification: bytes, length: int) -> bool:
        """Require both exposed identifier and image length before resuming.

        Args:
                target: COSEM object whose local metadata and cached values participate
                in the operation.
                identification: Nonempty binary firmware identifier, compared with meter
                metadata before resume.
                length: Total firmware image length in bytes.

        Returns:
                True only if both identifier and image length match exposed meter
            metadata.
        """
        return any(
            item.size == length and bytes(item.identification or b"") == identification
            for item in target.image_activate_info or []
        )

    async def image_update_async(
        self,
        target: Any,
        identification: bytes,
        image: bytes,
        options: GXImageUpdateOptions | None = None,
        check_access_rights: bool | None = None,
    ) -> None:
        """Transfer firmware, optionally verify/activate and report confirmed status.

        A matching bitmap is resumed; other images are initiated afresh. Missing
        blocks are retried only a bounded number of times. Verification and
        activation include action and polling in their respective deadlines.
        Activation recovery reconnects without sending the activation twice.

        Args:
                target: COSEM object whose local metadata and cached values participate
                in the operation.
                identification: Nonempty binary firmware identifier, compared with meter
                metadata before resume.
                image: Nonempty firmware bytes; compatibility with the meter is
                caller-owned.
                options: Firmware policy; None uses GXImageUpdateOptions. Poll/deadline
                durations are seconds.
                check_access_rights: Override local rights checks; None uses the reader
                setting. Meter rights still apply.

        Raises:
                asyncio.CancelledError: The caller cancels this task while waiting for
                ownership or performing I/O.
                TimeoutError: A bounded meter operation exceeds its deadline.
                OSError: The transport or requested file access fails.
                RuntimeError: Reader lifecycle or event-loop ownership prevents the
                operation.
                GXAccessDeniedError: An enabled local rights check denies permission; no
                request for that operation is sent.
                GXDLMSException: The meter rejects a requested protocol operation.
                ValueError: An argument, local index or decoded response is invalid.
        """
        identification, image = bytes(identification), bytes(image)
        if not identification or not image:
            raise ValueError(
                _("Image identifier and firmware bytes must not be empty.")
            )
        options = options or GXImageUpdateOptions()
        options.__post_init__()
        async with self._operation():
            check = check_access_rights
            attributes = {2, 3, 5}
            if options.verify or options.activate or options.resume:
                attributes.add(6)
            if options.activate or options.resume:
                attributes.add(7)
            for index in attributes:
                self._access(target, index, check, 0)
            for index in (
                (1, 2)
                + ((3,) if options.verify else ())
                + ((4,) if options.activate else ())
            ):
                self._access(target, index, check, 2)
            await self.read_async(target, 5, check)
            if not target.image_transfer_enabled:
                raise RuntimeError(_("Image transfer is disabled on the meter."))
            await self.read_async(target, 2, check)
            size = int(target.image_block_size)
            if not 0 < size <= 0x7FFFFFFF:
                raise ValueError(_("Invalid firmware block size."))
            blocks = (len(image) + size - 1) // size

            def report(stage: Any, transferred: Any) -> Any:
                """Report progress without allowing observers to control transfer.

                Args:
                        stage: Host-visible firmware lifecycle stage.
                        transferred: Number of image blocks sent or confirmed at this
                        stage.
                """
                self._observe(
                    options.on_progress,
                    GXImageUpdateProgress(
                        stage, transferred, blocks, min(len(image), transferred * size)
                    ),
                )

            resume = False
            if options.resume:
                await self.read_async(target, 6, check)
                await self.read_async(target, 7, check)
                resume = target.image_transfer_status == 1 and self._image_matches(
                    target, identification, len(image)
                )
            report(ImageUpdateStage.INITIATING, 0)
            if not resume:
                await self.method_async(
                    target,
                    1,
                    check_access_rights=check,
                    create_messages=lambda c: self._image_initiate(
                        c, target, identification, len(image)
                    ),
                )
            await self.read_async(target, 3, check)
            for attempt in range(options.max_block_transfer_retries + 1):
                status = str(target.image_transferred_blocks_status or "")
                transferred = status[:blocks].count("1")
                for index in range(blocks):
                    if index < len(status) and status[index] == "1":
                        continue
                    payload = image[index * size : (index + 1) * size]
                    await self.method_async(
                        target,
                        2,
                        (index, payload),
                        DataType.STRUCTURE,
                        check,
                        create_messages=lambda c, i=index, p=payload: self._image_block(
                            c, target, i, p
                        ),
                    )
                    transferred += 1
                    report(ImageUpdateStage.TRANSFERRING, transferred)
                await self.read_async(target, 3, check)
                if (
                    str(target.image_transferred_blocks_status or "")[:blocks].count(
                        "1"
                    )
                    == blocks
                ):
                    break
                if attempt == options.max_block_transfer_retries:
                    raise OSError(_("The meter did not confirm all firmware blocks."))
            if options.verify:
                report(ImageUpdateStage.VERIFYING, blocks)
                await asyncio.wait_for(
                    self._image_phase(target, 3, 3, options, check),
                    options.verification_timeout,
                )
            if options.activate:
                await self.read_async(target, 6, check)
                if target.image_transfer_status != 3:
                    raise RuntimeError(
                        _("Firmware must be verified before activation.")
                    )
                await self.read_async(target, 7, check)
                if not self._image_matches(target, identification, len(image)):
                    raise RuntimeError(_("Verified firmware identity does not match."))
                report(ImageUpdateStage.ACTIVATING, blocks)
                await asyncio.wait_for(
                    self._image_phase(target, 4, 6, options, check),
                    options.activation_timeout,
                )
            report(ImageUpdateStage.COMPLETED, blocks)

    @staticmethod
    def _image_initiate(client, target, identifier: bytes, length: int):
        """Encode binary image identity without the upstream string-only helper.

        Args:
                client: Caller-owned Gurux protocol client used to build and parse
                messages.
                target: COSEM object whose local metadata and cached values participate
                in the operation.
                identifier: Binary firmware identifier encoded as an OCTET_STRING.
                length: Total firmware image length in bytes.

        Returns:
                Client-generated frames containing the image-initiation action.
        """
        data = GXByteBuffer()
        data.set_uint8(DataType.STRUCTURE)
        data.set_uint8(2)
        _GXCommon.set_data(client.settings, data, DataType.OCTET_STRING, identifier)
        _GXCommon.set_data(client.settings, data, DataType.UINT32, length)
        return client.method(target, 1, data, DataType.ARRAY)

    @staticmethod
    def _image_block(client, target, index: int, payload: bytes):
        """Encode explicit UINT32/OCTET_STRING types for one image block.

        Args:
                client: Caller-owned Gurux protocol client used to build and parse
                messages.
                target: COSEM object whose local metadata and cached values participate
                in the operation.
                index: Zero-based image block number, encoded as UINT32.
                payload: Raw bytes belonging to the current firmware block.

        Returns:
                Client-generated frames containing the selected image block.
        """
        data = GXByteBuffer()
        data.set_uint8(DataType.STRUCTURE)
        data.set_uint8(2)
        _GXCommon.set_data(client.settings, data, DataType.UINT32, index)
        _GXCommon.set_data(client.settings, data, DataType.OCTET_STRING, payload)
        return client.method(target, 2, data, DataType.ARRAY)

    async def _image_phase(
        self, target, method: int, expected: int, options, check
    ) -> None:
        """Send one action, then poll; activation may reconnect but never repeat it.

        Args:
                target: COSEM object whose local metadata and cached values participate
                in the operation.
                method: Firmware action index: verification (3) or activation (4).
                expected: Expected certificate or terminal firmware status to compare
                against.
                options: Validated firmware polling and reconnect policy. The enclosing
                caller bounds the phase duration.
                check: Optional local permission override; None uses the reader setting.
        """
        # wait_for runs this coroutine in a child task: ownership is explicitly
        # transferred while the parent waits and no concurrent caller can enter.
        previous_owner = self._owner
        self._owner = asyncio.current_task()
        reconnect = method == 4 and options.reconnect_after_activation
        try:
            try:
                builder = target.image_verify if method == 3 else target.image_activate
                await self.method_async(
                    target,
                    method,
                    check_access_rights=check,
                    create_messages=lambda c: builder(c),
                )
            except GXDLMSException as error:
                if error.error_code != ErrorCode.TEMPORARY_FAILURE:
                    if not reconnect or error.error_code != ErrorCode.DISCONNECT_MODE:
                        raise
                    await self._reset_image_connection()
            except (TimeoutError, OSError):
                if not reconnect:
                    raise
                await self._reset_image_connection()
            while True:
                try:
                    if not self.is_connected:
                        if not reconnect:
                            raise OSError(_("The firmware session was disconnected."))
                        await self.initialize_connection_async()
                    await self.read_async(target, 6, check)
                    if target.image_transfer_status == expected:
                        return
                    if target.image_transfer_status in (4, 7):
                        raise RuntimeError(
                            _(
                                "The meter reported firmware verification or activation failure."
                            )
                        )
                except GXDLMSException as error:
                    if error.error_code != ErrorCode.TEMPORARY_FAILURE:
                        if (
                            not reconnect
                            or error.error_code != ErrorCode.DISCONNECT_MODE
                        ):
                            raise
                        await self._reset_image_connection()
                except (TimeoutError, OSError):
                    if not reconnect:
                        raise
                    await self._reset_image_connection()
                await asyncio.sleep(options.poll_interval)
        finally:
            self._owner = previous_owner

    async def _reset_image_connection(self) -> None:
        """Close an invalid activation session before attempting a new handshake."""
        self._connected = False
        self._opened = False
        await self.media.close()
