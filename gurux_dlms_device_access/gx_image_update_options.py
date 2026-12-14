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

"""Bounded firmware transfer, verification and activation policy."""

from dataclasses import dataclass
from typing import Callable, Optional

from ._localization import gettext as _


@dataclass
class GXImageUpdateOptions:
    """Firmware settings; polling/deadline durations are seconds.

    Resume requires exposed image identity and length. max_block_transfer_retries
    bounds retransmission passes after bitmap inspection. on_progress runs inline;
    observer exceptions cannot cancel firmware work. Cancel the asyncio task.

    Attributes:
            verify: Request verification and wait for confirmed success; defaults True.
            activate: Request activation after identity/verification checks; defaults
            True.
            resume: Reuse matching meter metadata and bitmap; defaults False.
            poll_interval: Positive status polling interval; defaults to one second.
            verification_timeout: Positive complete verification-phase deadline;
                    defaults to 1800 seconds.
            activation_timeout: Positive activation and confirmation deadline;
                    defaults to 1800 seconds.
            max_block_transfer_retries: Additional missing-block passes; defaults three.
            reconnect_after_activation: Reconnect after activation-related transport
                    loss without repeating the activation action; defaults True.
            on_progress: Optional inline GXImageUpdateProgress observer or sequence
                    of observers. Their exceptions cannot cancel transfer.

    Raises:
            ValueError: A polling interval or phase deadline is nonpositive, or
                    the retransmission count is negative.
    """

    verify: bool = True
    activate: bool = True
    resume: bool = False
    poll_interval: float = 1
    verification_timeout: float = 1800
    activation_timeout: float = 1800
    max_block_transfer_retries: int = 3
    reconnect_after_activation: bool = True
    on_progress: Optional[Callable] = None

    def __post_init__(self) -> None:
        """Reject nonpositive polling/deadlines and negative retry counts."""
        if (
            self.poll_interval <= 0
            or self.verification_timeout <= 0
            or self.activation_timeout <= 0
            or self.max_block_transfer_retries < 0
        ):
            raise ValueError(_("Invalid firmware timeout, polling or retry setting."))
