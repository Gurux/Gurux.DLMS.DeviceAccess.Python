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

"""Application-facing examples using caller-owned IGXAsyncMedia transports."""

from gurux_dlms import GXDLMSClient

from gurux_dlms_device_access import (
    GXDLMSConnectOptions,
    GXDLMSReader,
    GXImageUpdateOptions,
)
from gurux_dlms_device_access.gxdlms_reader import IGXAsyncMedia


async def read_and_write(
    client: GXDLMSClient, media: IGXAsyncMedia, target, value
) -> object:
    """Connect, read an attribute, write a candidate and always dispose the reader.

    Args:
        client: Configured Gurux DLMS client; remains caller-owned.
        media: Native asynchronous transport, opened here if needed.
        target: COSEM object with locally configured access and data type.
        value: Candidate value for attribute two.

    Returns:
        The converted value read before writing.

    Raises:
        Exception: Meter, transport or local permission failures propagate.
    """
    async with GXDLMSReader(client, media) as reader:
        await reader.connect_async(GXDLMSConnectOptions(read_association_view=False))
        previous = await reader.read_async(target, 2)
        await reader.write_async(target, 2, value)
        return previous


async def update_firmware(
    client: GXDLMSClient,
    media: IGXAsyncMedia,
    image_transfer,
    identifier: bytes,
    image: bytes,
) -> None:
    """Transfer, verify and activate caller-supplied firmware, then close media.

    The application is responsible for choosing compatible, authorized firmware.
    Cancellation propagates through the current asyncio task.
    """
    async with GXDLMSReader(client, media) as reader:
        await reader.connect_async()
        await reader.image_update_async(
            image_transfer, identifier, image, GXImageUpdateOptions(resume=True)
        )
