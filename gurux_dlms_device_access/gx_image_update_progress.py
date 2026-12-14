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

"""Immutable firmware progress reports."""

from dataclasses import dataclass

from .enums import ImageUpdateStage


@dataclass(frozen=True)
class GXImageUpdateProgress:
    """Immutable progress report delivered inline to application observers.

    Attributes:
            stage: Current host-visible transfer, verification or activation phase.
            transferred_blocks: Number of blocks sent or confirmed at this stage.
            total_blocks: Total blocks in the current image.
            transferred_bytes: Block progress capped at the actual image byte length.
    """

    stage: ImageUpdateStage
    transferred_blocks: int
    total_blocks: int
    transferred_bytes: int

    @property
    def percentage(self) -> float:
        """Return block progress from zero to one hundred percent.

        Returns:
                Transferred block percentage, or zero when no total blocks are recorded.
        """
        return (
            100 * self.transferred_blocks / self.total_blocks
            if self.total_blocks
            else 0
        )
