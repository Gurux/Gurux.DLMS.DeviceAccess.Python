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

"""Bounded asynchronous Gurux certificate signing service client."""

import json
from typing import Any

from gurux_dlms.asn.GXx509Certificate import GXx509Certificate

from ._localization import gettext as _


class GXCertificateService:
    """Submit ordered CSRs with full-request deadlines and public-key validation.

    A caller may supply an aiohttp ClientSession to reuse pooled connections.
    Otherwise one session is owned for the complete request and closed afterward.
    No cookies are retained. Cancellation closes the response immediately.
    """

    @staticmethod
    async def request_async(
        address: str,
        requests: Any,
        *,
        timeout: float = 100,
        max_response_bytes: int = 1024 * 1024,
        session: Any = None,
    ) -> Any:
        """Return certificates in CSR order after checking count and raw keys.

        Args:
                address: Gurux-compatible signing endpoint.
                requests: GXCertificateRequest sequence.
                timeout: Positive deadline in seconds, including streaming body reads.
                max_response_bytes: Positive JSON response size limit.
                session: Optional caller-owned aiohttp session.

        Raises:
                ValueError: Invalid limits, response shape or returned public keys.
                TimeoutError: Request or response body exceeds the full deadline.
                asyncio.CancelledError: Caller cancels the operation.
        """
        import aiohttp

        if not 0 < timeout <= 4294967.294 or max_response_bytes <= 0:
            raise ValueError(
                _("Invalid certificate service timeout or response limit.")
            )
        requests = list(requests)
        values = []
        # CertificateType: digital signature=0, key agreement=1, TLS=2.
        for request in requests:
            usages = {0: 1, 1: 16, 2: 17}
            if request.certificate_type not in usages:
                raise ValueError(_("Unsupported certificate type."))
            value = {
                "KeyUsage": usages[request.certificate_type],
                "CSR": request.certificate.to_der(),
            }
            if request.extended_key_usage:
                value["ExtendedKeyUsage"] = int(request.extended_key_usage)
            values.append(value)
        owned = session is None
        if owned:
            session = aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar())
        try:
            async with session.post(
                address,
                json={"Certificates": values},
                timeout=aiohttp.ClientTimeout(total=timeout),
            ) as response:
                response.raise_for_status()
                if (
                    response.content_length is not None
                    and response.content_length > max_response_bytes
                ):
                    raise ValueError(
                        _("The certificate service response is too large.")
                    )
                body = bytearray()
                async for chunk in response.content.iter_chunked(
                    min(8192, max_response_bytes + 1)
                ):
                    body.extend(chunk)
                    if len(body) > max_response_bytes:
                        raise ValueError(
                            _("The certificate service response is too large.")
                        )
            document = json.loads(body)
            certificates = (
                next(
                    (v for k, v in document.items() if k.lower() == "certificates"),
                    None,
                )
                if isinstance(document, dict)
                else None
            )
            if not isinstance(certificates, list) or len(certificates) != len(requests):
                raise ValueError(_("Invalid certificate service response."))
            result = []
            for encoded, request in zip(certificates, requests):
                if not isinstance(encoded, str):
                    raise ValueError(_("Invalid certificate service response."))
                certificate = GXx509Certificate.from_der(encoded)
                if bytes(certificate.public_key.raw_value) != bytes(
                    request.certificate.public_key.raw_value
                ):
                    raise ValueError(
                        _(
                            "The returned certificate public key does not match the request."
                        )
                    )
                result.append(certificate)
            return result
        finally:
            if owned:
                await session.close()
