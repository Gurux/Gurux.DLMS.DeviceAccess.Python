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

"""Rights-checked attributes, lists, actions and transactional profile reads."""

import copy
from types import SimpleNamespace
from typing import Any

from gurux_dlms import GXReplyData
from gurux_dlms.enums import Conformance, DataType

from ._localization import gettext as _
from .gx_access_denied_error import GXAccessDeniedError

_CURRENT = object()
"""Sentinel distinguishing current-value writes from explicit None."""


class _Operations:
    """Implement protocol operations under a shared reentrant session gate."""

    def _access(self, target, index: int, check, operation: int) -> None:
        """Validate the index and optionally enforce read/write/action access.

        Args:
                target: COSEM object whose local metadata and cached values participate
                in the operation.
                index: One-based index identifying the requested attribute or profile
                entry.
                check: Optional local permission override; None uses the reader setting.
                operation: Read (0), write (1), or method (2) selector for local
                permission validation.
        """
        count = (
            target.get_method_count()
            if operation == 2
            else target.get_attribute_count()
        )
        if not isinstance(index, int) or not 1 <= index <= count:
            raise ValueError(_("The attribute or method index is out of range."))
        if not (self.check_access_rights if check is None else check):
            return
        mask = int(
            target.get_method_access3(index)
            if operation == 2
            else target.get_access3(index)
        )
        association_v3 = any(
            getattr(item, "logical_name", "") == "0.0.40.0.0.255"
            and getattr(item, "version", 0) >= 3
            for item in getattr(self.client, "objects", ())
        )
        # Upstream Python setters leave the other rights representation at its
        # permissive default. Select v3 for a v3 association or an explicitly
        # nondefault mask; do not let that default override a legacy denial.
        use_v3 = association_v3 or mask != (1 if operation == 2 else 3)
        if not use_v3:
            access = int(
                target.get_method_access(index)
                if operation == 2
                else target.get_access(index)
            )
            allowed = (
                access != 0
                if operation == 2
                else access in ((1, 3, 4, 6) if operation == 0 else (2, 3, 5, 6))
            )
        else:
            allowed = bool(mask & (2 if operation == 1 else 1))
            cipher = getattr(self.client, "ciphering", None)
            security = int(getattr(cipher, "security", 0))
            signing = int(getattr(cipher, "signing", 0))
            keys = getattr(cipher, "signing_key_pair", None)
            if mask & (4 | 32) and not security & 0x10:
                allowed = False
            if mask & (8 | 64) and not security & 0x20:
                allowed = False
            if mask & (16 | 128) and not signing & 1:
                if not keys or not all(keys):
                    allowed = False
        if not allowed:
            raise GXAccessDeniedError(_("Local access rights deny this operation."))

    async def read_async(
        self, target: Any, attribute_index: int, check_access_rights: bool | None = None
    ) -> Any:
        """Read an attribute, learn its wire type and update the original object.

        Returns the converted Gurux value. Local denials send no request; meter
        errors, timeouts and cancellation propagate.

        Args:
                target: COSEM object whose local metadata and cached values participate
                in the operation.
                attribute_index: One-based COSEM attribute index.
                check_access_rights: Override local rights checks; None uses the reader
                setting. Meter rights still apply.

        Returns:
                Converted Gurux attribute value after updating the target object.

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
        async with self._operation():
            self._access(target, attribute_index, check_access_rights, 0)
            reply = await self.exchange_async(lambda c: c.read(target, attribute_index))
            if target.get_data_type(attribute_index) == DataType.NONE:
                target.set_data_type(attribute_index, reply.value_type)
            return self.client.update_value(target, attribute_index, reply.value)

    async def write_async(
        self,
        target: Any,
        attribute_index: int,
        value: Any = _CURRENT,
        check_access_rights: bool | None = None,
    ) -> None:
        """Write current or candidate value; commit candidate only after acceptance.

        Omitting value writes current state; explicit None writes a null value.
        A detached object holds candidates during request encoding. A failed
        exchange leaves the caller's object unchanged.

        Args:
                target: COSEM object whose local metadata and cached values participate
                in the operation.
                attribute_index: One-based COSEM attribute index.
                value: Candidate attribute value. Omit to write current state; explicit
                None writes a null candidate.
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
        async with self._operation():
            self._access(target, attribute_index, check_access_rights, 1)
            candidate = target
            if value is not _CURRENT:
                candidate = copy.deepcopy(target)
                self.client.update_value(candidate, attribute_index, value)
            await self.exchange_async(lambda c: c.write(candidate, attribute_index))
            if value is not _CURRENT:
                self.client.update_value(target, attribute_index, value)
            clear = getattr(target, "clearDirty", None)
            if clear:
                clear(attribute_index)

    async def method_async(
        self,
        target: Any,
        method_index: int,
        value: Any = None,
        data_type: DataType = DataType.NONE,
        check_access_rights: bool | None = None,
        *,
        create_messages: Any = None,
    ) -> Any:
        """Invoke a COSEM method or a typed request builder, returning its value.

        create_messages receives the client under the session gate and replaces
        generic action encoding. Local method rights are always checked first.

        Args:
                target: COSEM object whose local metadata and cached values participate
                in the operation.
                method_index: One-based COSEM method index.
                value: Value passed to the operation or observer without changing its
                protocol representation.
                data_type: DLMS wire type used to encode the method argument.
                check_access_rights: Override local rights checks; None uses the reader
                setting. Meter rights still apply.
                create_messages: Synchronous request factory called with the client
                while holding the session gate.

        Returns:
                Decoded return value of the COSEM action, which may be None.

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
        async with self._operation():
            self._access(target, method_index, check_access_rights, 2)
            factory = create_messages or (
                lambda c: c.method(target, method_index, value, data_type)
            )
            return (await self.exchange_async(factory)).value

    async def read_list_async(
        self, items: Any, check_access_rights: bool | None = None
    ) -> None:
        """Read (object, attribute) pairs, prevalidating the entire list's rights.

        Args:
                items: Iterable of (COSEM object, one-based attribute index) pairs.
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
        async with self._operation():
            items = list(items)
            for target, index in items:
                self._access(target, index, check_access_rights, 0)
            if not items:
                return
            if not self.client.negotiated_conformance & Conformance.MULTIPLE_REFERENCES:
                for target, index in items:
                    await self.read_async(target, index, check_access_rights)
                return
            values = []
            for frame in self.client.read_list(items):
                reply = GXReplyData()
                await self.read_data_block_async(frame, reply)
                values.extend(reply.value or [])
            if len(values) != len(items):
                raise ValueError(_("The reply item count does not match the request."))
            self.client.update_values(items, values)

    async def write_list_async(
        self, items: Any, check_access_rights: bool | None = None
    ) -> None:
        """Write current values after prevalidating every requested permission.

        Args:
                items: Iterable of (COSEM object, one-based attribute index) pairs.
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
        async with self._operation():
            items = list(items)
            for target, index in items:
                self._access(target, index, check_access_rights, 1)
            if not items:
                return
            if not self.client.negotiated_conformance & Conformance.MULTIPLE_REFERENCES:
                for target, index in items:
                    await self.write_async(
                        target, index, check_access_rights=check_access_rights
                    )
                return
            requests = []
            for target, index in items:
                requests.append(
                    SimpleNamespace(
                        target=target,
                        index=index,
                        selector=0,
                        parameters=None,
                        get_data_type=lambda t=target, i=index: t.get_data_type(i),
                    )
                )
            await self.exchange_async(lambda c: c.write_list(requests))

    async def read_rows_by_entry_async(
        self,
        target: Any,
        index: int,
        count: int,
        check_access_rights: bool | None = None,
    ) -> Any:
        """Read profile entries; restore the previous buffer on failure.

        Args:
                target: COSEM object whose local metadata and cached values participate
                in the operation.
                index: One-based index identifying the requested attribute or profile
                entry.
                count: Number of profile entries; zero is passed unchanged to the
                client.
                check_access_rights: Override local rights checks; None uses the reader
                setting. Meter rights still apply.

        Returns:
                Decoded profile rows also stored in the target buffer.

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
        if index < 1 or count < 0:
            raise ValueError(_("Invalid profile entry index or count."))
        return await self._profile(
            target,
            lambda c: c.read_rows_by_entry(target, index, count),
            check_access_rights,
        )

    async def read_rows_by_range_async(
        self, target: Any, start: Any, end: Any, check_access_rights: bool | None = None
    ) -> Any:
        """Read a profile time range; restore the previous buffer on failure.

        Args:
                target: COSEM object whose local metadata and cached values participate
                in the operation.
                start: Inclusive profile range start accepted by the Gurux client.
                end: Profile range end accepted by the Gurux client; must not precede
                start.
                check_access_rights: Override local rights checks; None uses the reader
                setting. Meter rights still apply.

        Returns:
                Decoded profile rows also stored in the target buffer.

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
        if start > end:
            raise ValueError(_("The profile start must not exceed the end."))
        return await self._profile(
            target,
            lambda c: c.read_rows_by_range(target, start, end),
            check_access_rights,
        )

    async def _profile(self, target, factory, check):
        """Isolate profile buffer mutation until the complete read succeeds.

        Args:
                target: COSEM object whose local metadata and cached values participate
                in the operation.
                factory: Synchronous request factory executed while holding the session
                gate.
                check: Optional local permission override; None uses the reader setting.

        Returns:
                Converted profile rows after the entire exchange succeeds.
        """
        async with self._operation():
            self._access(target, 2, check, 0)
            previous = target.buffer
            target.buffer = []
            try:
                reply = await self.exchange_async(factory)
                return self.client.update_value(target, 2, reply.value)
            except BaseException:
                target.buffer = previous
                raise
