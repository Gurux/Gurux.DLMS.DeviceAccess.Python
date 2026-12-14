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

"""Firmware progress stages independent of meter status codes."""

from enum import IntEnum


class ImageUpdateStage(IntEnum):
    """Host-visible transfer lifecycle stages."""

    INITIATING = 0
    """Preparing or resuming an image transfer."""
    TRANSFERRING = 1
    """Sending missing firmware blocks and checking the meter bitmap."""
    VERIFYING = 2
    """Waiting for confirmed verification of the transferred image."""
    ACTIVATING = 3
    """Waiting for confirmed activation, including recovery reconnects."""
    COMPLETED = 4
    """All phases requested by the caller completed successfully."""
