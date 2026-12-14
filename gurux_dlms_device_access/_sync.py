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

"""Blocking facade sharing one persistent event loop for native async media."""

import asyncio
import functools
from typing import Any

from ._localization import gettext as _


def install_sync_methods(reader_class: Any) -> None:
    """Install snake_case blocking counterparts of all public async operations.

    A persistent loop preserves media tasks across calls. Blocking methods must
    be used from one thread and cannot run inside an already running event loop.
    Never mix blocking and asynchronous ownership on a reader instance.

    Args:
            reader_class: Reader class receiving blocking delegates for its public async
            methods.
    """
    names = (
        "connect",
        "initialize_connection",
        "snrm_request",
        "aarq_request",
        "initialize_optical_head",
        "ensure_association_view",
        "get_association_view",
        "release",
        "disconnect",
        "close",
        "dispose",
        "exchange",
        "read_dlms_packet",
        "read_data_block",
        "read",
        "write",
        "method",
        "read_list",
        "write_list",
        "read_rows_by_entry",
        "read_rows_by_range",
        "image_update",
        "generate_certificates",
        "export_meter_certificates",
        "read_all",
        "get_scalers_and_units",
        "get_profile_generic_columns",
        "get_profile_generics",
        "get_read_out",
        "get_compact_data",
    )
    for name in names:
        asynchronous = getattr(reader_class, name + "_async")
        setattr(reader_class, name, _blocking(asynchronous, name))


def _blocking(asynchronous, name):
    """Create a documented blocking delegate preserving the async signature.

    Args:
            asynchronous: Async implementation to invoke on the reader-owned persistent
            loop.
            name: Public snake_case name of the blocking delegate.

    Returns:
            Blocking delegate with the async implementation signature and documentation.
    """

    @functools.wraps(asynchronous)
    def call(self, *args: Any, **kwargs: Any) -> Any:
        """Run the corresponding asynchronous operation on the owned sync loop."""
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            raise RuntimeError(
                _("Use asynchronous reader methods inside an event loop.")
            )
        if self._bound_loop is not None and self._sync_loop is None:
            raise RuntimeError(
                _("A reader cannot mix asynchronous and blocking ownership.")
            )
        if self._sync_loop is None:
            self._sync_loop = asyncio.new_event_loop()
        if self._sync_loop.is_closed():
            if name == "dispose":
                return None
            raise RuntimeError(_("The reader has been disposed."))
        try:
            return self._sync_loop.run_until_complete(
                asynchronous(self, *args, **kwargs)
            )
        finally:
            if name == "dispose":
                self._sync_loop.close()

    call.__name__ = name
    call.__doc__ = (
        "Blocking counterpart of "
        + asynchronous.__name__
        + ".\n\n"
        + (asynchronous.__doc__ or "")
    )
    return call
