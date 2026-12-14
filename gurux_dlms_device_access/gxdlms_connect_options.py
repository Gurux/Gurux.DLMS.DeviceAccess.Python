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

"""Connection handshake and optical-head configuration."""

from dataclasses import dataclass
from typing import Optional

from ._localization import gettext as _


@dataclass
class GXDLMSConnectOptions:
    """Copied handshake settings; all integer time values are milliseconds.

    invocation_counter selects a public counter object; None disables discovery.
    read_association_view controls discovery after authentication. Optical delays
    may be zero; receive timeouts and retry_count must be positive.

    Attributes:
            wait_time: Positive transport-open and packet timeout; defaults to 5000 ms.
            retry_count: Positive maximum rejected-packet attempts; defaults to three.
            optical_head_initial_delay: Delay before identification; defaults to 1000
            ms.
            optical_head_switch_delay: Delay after mode-E ACK; defaults to 200 ms.
            optical_head_ready_delay: Delay after host serial switching; defaults to 800
            ms.
            optical_head_echo_wait_time: Optional echo timeout; defaults to 2000 ms.
            optical_head_invalid_response_wait_time: Invalid-reply drain timeout;
                    defaults to 100 ms.
            invocation_counter: Public counter logical name, or None to skip discovery.
            ignore_snrm_with_pre_established: Skip HDLC negotiation when the client
                    explicitly indicates a pre-established association.
            read_association_view: Discover a missing association view after connecting.

    Raises:
            ValueError: A receive timeout or retry count is nonpositive, or a delay
                    is negative. Validation occurs during construction and when copied.
    """

    wait_time: int = 5000
    retry_count: int = 3
    optical_head_initial_delay: int = 1000
    optical_head_switch_delay: int = 200
    optical_head_ready_delay: int = 800
    optical_head_echo_wait_time: int = 2000
    optical_head_invalid_response_wait_time: int = 100
    invocation_counter: Optional[str] = None
    ignore_snrm_with_pre_established: bool = False
    read_association_view: bool = True

    def __post_init__(self) -> None:
        """Validate receive timeouts, retry count and optical delays."""
        if any(
            value <= 0
            for value in (
                self.wait_time,
                self.retry_count,
                self.optical_head_echo_wait_time,
                self.optical_head_invalid_response_wait_time,
            )
        ) or any(
            value < 0
            for value in (
                self.optical_head_initial_delay,
                self.optical_head_switch_delay,
                self.optical_head_ready_delay,
            )
        ):
            raise ValueError(_("Invalid connection timeout, retry or delay setting."))
