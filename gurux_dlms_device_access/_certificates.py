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

"""Certificate generation, meter import/export and persistent PEM files."""

import asyncio
from pathlib import Path
from typing import Any

from gurux_dlms.asn.GXAsn1Converter import GXAsn1Converter
from gurux_dlms.asn.GXCertificateRequest import GXCertificateRequest
from gurux_dlms.asn.GXPkcs8 import GXPkcs8
from gurux_dlms.asn.GXPkcs10 import GXPkcs10
from gurux_dlms.asn.GXx509Certificate import GXx509Certificate
from gurux_dlms.ecdsa.enums.Ecc import Ecc
from gurux_dlms.ecdsa.GXEcdsa import GXEcdsa
from gurux_dlms.enums import Authentication
from gurux_dlms.objects.enums.CertificateEntity import CertificateEntity
from gurux_dlms.objects.enums.CertificateType import CertificateType

from ._localization import gettext as _
from .gx_access_denied_error import GXAccessDeniedError
from .gx_certificate_service import GXCertificateService


class _Certificates:
    """Run certificate workflows using existing Gurux ASN.1 and ECC primitives."""

    @staticmethod
    def _certificate_directory(directory) -> Path:
        """Resolve a mandatory output root and create Gurux PEM subdirectories.

        Args:
                directory: Explicit output root for Gurux PEM key and certificate
                subdirectories.

        Returns:
                Absolute output directory after the Gurux PEM subdirectories exist.
        """
        if directory is None or not str(directory).strip():
            raise ValueError(_("A certificate output directory is required."))
        root = Path(directory).resolve()
        for name in ("Keys", "Keys384", "Certificates", "Certificates384"):
            (root / name).mkdir(parents=True, exist_ok=True)
        return root

    async def generate_certificates_async(
        self,
        security_setup: Any,
        directory: Any,
        address: str = "https://certificates.gurux.fi/api/CertificateGenerator",
    ) -> None:
        """Generate client/meter keys, sign CSRs, import and verify round trips.

        Stores private keys and certificates beneath the explicit root. Requires
        authenticated meter access and signing-service authorization. Cryptographic
        and PEM processing is synchronous; cancellation is observed between stages.

        Args:
                security_setup: Security setup object whose attributes and COSEM methods
                are accessed.
                directory: Explicit output root for Gurux PEM key and certificate
                subdirectories.
                address: Gurux-compatible certificate signing service HTTP endpoint.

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
        root = self._certificate_directory(directory)
        async with self._operation(False):
            if self.client.authentication < Authentication.LOW:
                raise GXAccessDeniedError(
                    _("Certificate generation requires authentication.")
                )
            await self.initialize_connection_async()
            for index in (3, 4, 5):
                await self.read_async(security_setup, index)
            client_title = security_setup.clientSystemTitle
            if not client_title or len(client_title) != 8:
                client_title = self.client.ciphering.systemTitle
            subject = GXAsn1Converter.systemTitleToSubject(client_title)
            requests = []
            kinds = (CertificateType.DIGITAL_SIGNATURE, CertificateType.KEY_AGREEMENT)
            for kind in kinds:
                await asyncio.sleep(0)
                pair = GXEcdsa.generateKeyPair(Ecc.P256)
                key = GXPkcs8(pair)
                key.save(str(root / GXPkcs8.getFilePath(Ecc.P256, kind, client_title)))
                requests.append(
                    GXCertificateRequest(
                        kind, GXPkcs10.createCertificateSigningRequest(pair, subject)
                    )
                )
            for kind in kinds:
                await self.method_async(
                    security_setup,
                    4,
                    create_messages=lambda c, k=kind: security_setup.generateKeyPair(
                        c, k
                    ),
                )
            server_subject = GXAsn1Converter.systemTitleToSubject(
                security_setup.serverSystemTitle
            )
            for kind in kinds:
                value = await self.method_async(
                    security_setup,
                    5,
                    create_messages=lambda c, k=kind: (
                        security_setup.generateCertificate(c, k)
                    ),
                )
                csr = GXPkcs10(value)
                if server_subject not in csr.subject:
                    raise ValueError(
                        _("The server CSR subject does not match its system title.")
                    )
                requests.append(GXCertificateRequest(kind, csr))
            certificates = await GXCertificateService.request_async(
                address,
                requests,
                timeout=self.options.certificate_service_timeout,
                max_response_bytes=self.options.certificate_service_max_response_bytes,
            )
            for certificate in certificates:
                await asyncio.sleep(0)
                certificate.save(str(root / GXx509Certificate.getFilePath(certificate)))
                await self.method_async(
                    security_setup,
                    6,
                    create_messages=lambda c, cert=certificate: (
                        security_setup.importCertificate(c, cert)
                    ),
                )
            for certificate, request in zip(certificates, requests):
                if server_subject in certificate.subject:
                    entity, title = (
                        CertificateEntity.SERVER,
                        security_setup.serverSystemTitle,
                    )
                elif subject in certificate.subject:
                    entity, title = CertificateEntity.CLIENT, client_title
                else:
                    raise ValueError(
                        _(
                            "The signed certificate subject does not match its system title."
                        )
                    )
                value = await self.method_async(
                    security_setup,
                    7,
                    create_messages=lambda c, e=entity, t=title, k=request.certificateType: (
                        security_setup.exportCertificateByEntity(c, e, k, t)
                    ),
                )
                self._verify_certificate(value, certificate)
                value = await self.method_async(
                    security_setup,
                    7,
                    create_messages=lambda c, cert=certificate: (
                        security_setup.exportCertificateBySerial(
                            c, cert.serialNumber, cert.issuerRaw
                        )
                    ),
                )
                self._verify_certificate(value, certificate)

    @staticmethod
    def _verify_certificate(value, expected) -> None:
        """Require byte-equivalent exported DER rather than only matching metadata.

        Args:
                value: Value passed to the operation or observer without changing its
                protocol representation.
                expected: Expected certificate or terminal firmware status to compare
                against.
        """
        if bytes(value) != bytes(expected.encoded):
            raise ValueError(
                _("The exported certificate does not match the imported certificate.")
            )

    async def export_meter_certificates_async(
        self, security_setup: Any, directory: Any
    ) -> None:
        """Export all meter certificates to PEM and always close the connection.

        Args:
                security_setup: Security setup object whose attributes and COSEM methods
                are accessed.
                directory: Explicit output root for Gurux PEM key and certificate
                subdirectories.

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
        root = self._certificate_directory(directory)
        async with self._operation(False):
            try:
                await self.initialize_connection_async()
                for index in (3, 5, 6):
                    await self.read_async(security_setup, index)
                for info in security_setup.certificates:
                    value = await self.method_async(
                        security_setup,
                        7,
                        create_messages=lambda c, i=info: (
                            security_setup.exportCertificateBySerial(
                                c, i.serialNumber, i.issuerRaw
                            )
                        ),
                    )
                    certificate = GXx509Certificate(value)
                    certificate.save(
                        str(root / GXx509Certificate.getFilePath(certificate))
                    )
                    await asyncio.sleep(0)
            finally:
                await self.close_async()
