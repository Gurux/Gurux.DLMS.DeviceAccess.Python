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

"""Bulk register, profile and object readout with optional XML persistence."""

from datetime import datetime
from types import SimpleNamespace
from typing import Any

from gurux_dlms import GXByteBuffer, GXDLMSException
from gurux_dlms.enums import Conformance, ObjectType
from gurux_dlms.internal._GXCommon import _GXCommon
from gurux_dlms.internal._GXDataInfo import _GXDataInfo
from gurux_dlms.objects import GXDLMSObject, GXXmlWriterSettings

from ._localization import gettext as _


class _Readout:
    """Read object metadata and readable values through the checked reader API."""

    async def get_scalers_and_units_async(self) -> None:
        """Read register scaler/unit metadata, propagating communication failures.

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
        """
        async with self._operation():
            for target in self.client.objects:
                if target.object_type in (
                    ObjectType.REGISTER,
                    ObjectType.EXTENDED_REGISTER,
                ):
                    await self.read_async(target, 3)
                elif target.object_type == ObjectType.DEMAND_REGISTER:
                    await self.read_async(target, 4)

    async def get_profile_generic_columns_async(self) -> None:
        """Read profile capture-object definitions before reading profile buffers.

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
        """
        async with self._operation():
            for target in self.client.objects:
                if target.object_type == ObjectType.PROFILE_GENERIC:
                    await self.read_async(target, 3)

    async def get_profile_generics_async(self, items: Any = None) -> None:
        """Read capacities, first row and today's range when selective access exists.

        Args:
                items: Optional iterable of profile objects; None selects every profile
                in the association.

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
        """
        async with self._operation():
            if items is None:
                items = self.client.objects.get_objects(ObjectType.PROFILE_GENERIC)
            for target in items:
                for index in (7, 8):
                    if self._can_read(target, index):
                        await self.read_async(target, index)
                access = self.client.negotiated_conformance & (
                    Conformance.PARAMETERIZED_ACCESS | Conformance.SELECTIVE_ACCESS
                )
                if (
                    not target.entries_in_use
                    or not target.capture_objects
                    or not access
                ):
                    continue
                try:
                    self.show_value(
                        await self.read_rows_by_entry_async(target, 1, 1), 2
                    )
                except (GXDLMSException, PermissionError) as error:
                    self._readout_error(error)
                try:
                    start = datetime.now().replace(
                        hour=0, minute=0, second=0, microsecond=0
                    )
                    self.show_value(
                        await self.read_rows_by_range_async(
                            target, start, datetime.max
                        ),
                        2,
                    )
                except (GXDLMSException, PermissionError) as error:
                    self._readout_error(error)

    def _can_read(self, target, index: int) -> bool:
        """Evaluate legacy and version-three rights consistently for bulk reads.

        Args:
                target: COSEM object whose local metadata and cached values participate
                in the operation.
                index: One-based index identifying the requested attribute or profile
                entry.

        Returns:
                True if the enabled local rights policy allows the attribute.
        """
        try:
            self._access(target, index, None, 0)
            return True
        except PermissionError:
            return False

    def _readout_error(self, error: Exception) -> None:
        """Trace an attribute-level failure while allowing the readout to continue.

        Args:
                error: Attribute-level exception reported through the enabled trace
                callback.
        """
        if self.options.trace_level:
            self._observe(
                self.on_trace,
                _("An attribute could not be read: {error}").format(error=error),
            )

    async def get_compact_data_async(self, target: Any) -> Any:
        """Read/decode compact-data capture definitions, template and buffer.

        Accepts a Gurux compact object or a generic GXDLMSObject of COMPACT_DATA
        type. This accommodates Python DLMS versions without GXDLMSCompactData.
        Returns decoded rows and publishes them to the application trace.

        Args:
                target: COSEM object whose local metadata and cached values participate
                in the operation.

        Returns:
                Decoded compact-array rows; a concrete compact object is also updated
            when supported.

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
        """
        async with self._operation():
            values = {}
            for index in (3, 5, 2):
                # Generic upstream objects cannot supply attribute counts.
                rights = SimpleNamespace(
                    get_attribute_count=lambda: 6,
                    get_access=target.get_access,
                    get_access3=target.get_access3,
                )
                self._access(rights, index, None, 0)
                reply = await self.exchange_async(lambda c, i=index: c.read(target, i))
                values[index] = reply.value
                if type(target) is not GXDLMSObject:
                    self.client.update_value(target, index, reply.value)
            template = values[5]
            payload = values[2]
            buffer = GXByteBuffer(template)
            _GXCommon.set_object_count(len(payload), buffer)
            buffer.set(payload)
            info = _GXDataInfo()
            rows = _GXCommon.get_compact_array(self.client.settings, buffer, info)
            if not info.complete:
                raise ValueError(_("The compact-data buffer is incomplete."))
            self.show_value(rows, 2)
            return rows

    async def get_read_out_async(self) -> None:
        """Read each object's requested readable attributes, excluding profile data.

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
        """
        async with self._operation():
            for target in self.client.objects:
                if target.object_type == ObjectType.PROFILE_GENERIC:
                    continue
                if target.object_type == ObjectType.COMPACT_DATA:
                    await self.get_compact_data_async(target)
                    continue
                for index in target.get_attribute_index_to_read(False):
                    try:
                        self._access(target, index, None, 0)
                    except PermissionError:
                        continue
                    try:
                        self.show_value(await self.read_async(target, index), index)
                    except (GXDLMSException, PermissionError) as error:
                        self._readout_error(error)

    def show_value(self, value: Any, position: int) -> None:
        """Publish an attribute value to the enabled application trace callback.

        Args:
                value: Value passed to the operation or observer without changing its
                protocol representation.
                position: One-based attribute position included in the diagnostic
                report.
        """
        if self.options.trace_level:
            self._observe(self.on_trace, f"{position}: {value}")

    async def read_all_async(
        self, output_file: Any = None, settings: Any = None
    ) -> None:
        """Discover, read metadata/values/profiles, optionally save XML and close.

        By default export association metadata only (values=False), matching C#.
        Passing None disables file access. Communication errors propagate while
        the transport is closed in the finally block.

        Args:
                output_file: Optional XML path. None disables cache/export file access.
                settings: Optional Gurux XML writer settings; default export omits
                attribute values.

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
        """
        async with self._operation(False):
            try:
                await self.initialize_connection_async()
                await self.get_association_view_async(output_file)
                await self.get_scalers_and_units_async()
                await self.get_profile_generic_columns_async()
                await self.get_read_out_async()
                await self.get_profile_generics_async()
                if output_file:
                    if settings is None:
                        settings = GXXmlWriterSettings()
                        settings.values = False
                    self.client.objects.save(str(output_file), settings)
            finally:
                await self.close_async()
