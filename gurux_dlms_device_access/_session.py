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

"""Task-owned reentrant session serialization and cancellation cleanup."""

import asyncio
from contextlib import asynccontextmanager

from ._localization import gettext as _
from .gx_access_denied_error import GXAccessDeniedError


class _Session:
    """Serialize protocol builders and I/O using the reader's owning event loop."""

    @asynccontextmanager
    async def _operation(
        self, require_connection: bool = True, allow_disposed: bool = False
    ):
        """Hold the gate; only active-operation failures invalidate media.

        Cancellation waiting for ownership has no side effects. Nested calls
        reenter only from the exact owning task, never from inherited context.

        Args:
                require_connection: Require a usable authenticated association before
                yielding ownership.
                allow_disposed: Allow terminal cleanup to run after the reader has been
                disposed.

        Yields:
                None while this task owns the session gate. Waiting cancellation does
            not close another task's media.

        Raises:
                asyncio.CancelledError: Cancellation propagates after active-operation
                cleanup.
                RuntimeError: The reader is disposed, disconnected when required, or
                bound to another loop.
        """
        task = asyncio.current_task()
        loop = asyncio.get_running_loop()
        if self._bound_loop is None:
            self._bound_loop = loop
        elif self._bound_loop is not loop:
            raise RuntimeError(_("Use one event loop per reader instance."))
        owns = self._owner is not task
        if owns:
            await self._gate.acquire()
            self._owner = task
        try:
            if self._disposed and not allow_disposed:
                raise RuntimeError(_("The reader has been disposed."))
            if require_connection and not self.is_connected:
                raise RuntimeError(_("Connect the reader before this operation."))
            try:
                yield
            except GXAccessDeniedError:
                raise
            except (asyncio.CancelledError, TimeoutError, OSError):
                self._connected = False
                self._opened = False
                # A separate cleanup task survives cancellation of the caller.
                cleanup = asyncio.create_task(self.media.close())
                try:
                    await asyncio.shield(cleanup)
                except asyncio.CancelledError:
                    await cleanup
                except Exception:
                    pass
                raise
            except Exception as error:
                if getattr(error, "error_code", None) == -4:
                    self._connected = False
                raise
        finally:
            if owns:
                self._owner = None
                self._gate.release()

    @staticmethod
    def _observe(callback, value) -> None:
        """Deliver diagnostics without letting observer errors control I/O.

        Args:
                callback: Optional observer callable or sequence of callables, invoked
                inline.
                value: Value passed to the operation or observer without changing its
                protocol representation.

        Observer exceptions, including subscriber-thrown CancelledError, are isolated.
        Cancel the owning task to stop the meter operation.
        """
        if callback:
            for observer in (
                callback if isinstance(callback, (tuple, list)) else (callback,)
            ):
                try:
                    observer(value)
                except (Exception, asyncio.CancelledError):
                    pass
