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

"""Immutable wire packet diagnostics."""

from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass(frozen=True)
class GXPacketTrace:
    """Immutable packet diagnostic safe to retain after the observer returns.

    Attributes:
            sent: True for transmitted bytes and False for received bytes.
            data: Immutable copy detached from mutable transport buffers.
            timestamp: Aware UTC creation time, or a caller-supplied datetime.
    """

    sent: bool
    data: bytes
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        """Detach packet storage from mutable transport buffers."""
        object.__setattr__(self, "data", bytes(self.data))
