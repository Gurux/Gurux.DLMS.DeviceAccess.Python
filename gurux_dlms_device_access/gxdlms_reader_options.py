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

"""Configuration copied when a reader is constructed."""

from dataclasses import dataclass
from typing import Callable, Optional

from ._localization import gettext as _


@dataclass
class GXDLMSReaderOptions:
    """Session defaults; milliseconds for packet/frame times, seconds for HTTP.

    Attributes:
            wait_time: Positive complete packet timeout, default 5000 ms.
            retry_count: Maximum rejected-packet attempts; timeouts are never retried.
            frame_delay: Minimum interval between requests in milliseconds.
            trace_level: Zero disables text diagnostics.
            check_access_rights: Enforce locally known permissions.
            association_view_loaded: Caller supplied a previously discovered view.
            initialize_media: Optional synchronous initializer replacing mode E.
            initialize_media_async: Optional awaitable initializer replacing mode E.
            certificate_service_timeout: Complete signing HTTP deadline in seconds.
            certificate_service_max_response_bytes: Maximum complete JSON body size.
    """

    wait_time: int = 5000
    retry_count: int = 3
    frame_delay: int = 0
    trace_level: int = 0
    check_access_rights: bool = True
    association_view_loaded: bool = False
    initialize_media: Optional[Callable] = None
    initialize_media_async: Optional[Callable] = None
    certificate_service_timeout: float = 100
    certificate_service_max_response_bytes: int = 1024 * 1024

    def __post_init__(self) -> None:
        """Reject invalid deadlines and mutually exclusive initializers."""
        if (
            self.wait_time <= 0
            or self.retry_count <= 0
            or self.frame_delay < 0
            or not 0 < self.certificate_service_timeout <= 4294967.294
            or self.certificate_service_max_response_bytes <= 0
        ):
            raise ValueError(_("Invalid reader timeout, retry or size setting."))
        if self.initialize_media and self.initialize_media_async:
            raise ValueError(_("Choose only one media initializer."))
